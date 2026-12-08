// Port of pkg/ring0/pagetables for amd64: pagetables.go, allocator.go,
// pagetables_amd64.go, pagetables_x86.go, pcids.go, pcids_x86.go,
// walker_generic.go, and walker_amd64.go. Go generates one copy of the
// walker per visitor (walker_map_amd64.go and friends); the port has one
// generic walker that the JIT specializes per visitor struct.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Interop;
using System.Runtime.Intrinsics.X86;
using PteSpace = Gvx.Ring0.Pagetables.PteAddressSpace<Gvx.Ring0.Pagetables.Amd64.PTEs>;

namespace Gvx.Ring0.Pagetables.Amd64;

/// <summary>Package-level members of pkg/ring0/pagetables on amd64.</summary>
public static class Pagetables
{
    internal const int PteShift = 12;
    internal const int PmdShift = 21;
    internal const int PudShift = 30;
    internal const int P4dShift = 39;

    internal const ulong PteMask = 0x1ffUL << PteShift;
    internal const ulong PmdMask = 0x1ffUL << PmdShift;
    internal const ulong PudMask = 0x1ffUL << PudShift;
    internal const ulong P4dMask = 0x1ffUL << P4dShift;

    internal const ulong PteSize = 1UL << PteShift;
    internal const ulong PmdSize = 1UL << PmdShift;
    internal const ulong PudSize = 1UL << PudShift;
    internal const ulong P4dSize = 1UL << P4dShift;

    internal const ulong ExecuteDisable = 1UL << 63;
    internal const int EntriesPerPage = 512;

    // Bits in page table entries.
    internal const ulong Present = 0x001;
    internal const ulong Writable = 0x002;
    internal const ulong User = 0x004;
    internal const ulong Accessed = 0x020;
    internal const ulong Dirty = 0x040;
    internal const ulong Super = 0x080;
    internal const ulong Global = 0x100;
    internal const ulong OptionMask = ExecuteDisable | 0xfff;
    internal const int WriteThroughShift = 3;
    internal const ulong PatIndexMask = 0x3;

    /// <summary>The maximum PCID value (Go: limitPCID).</summary>
    internal const ushort LimitPCID = 4095;

    // Address constraints. InitArch widens them for every PageTables when it
    // enables 5-level paging, as Go's package variables do.
    internal static ulong LowerTop = 0x00007fffffffffff;
    internal static ulong UpperBottom = 0xffff800000000000;
    internal static int PgdShift = 39;
    internal static ulong PgdMask = 0x1ffUL << 39;
    internal static ulong PgdSize = 1UL << 39;

    private static bool s_la57Enabled = true;

    /// <summary>Overrides the host LA57 check, for tests. Null asks the CPU.</summary>
    internal static bool? ForceLA57;

    /// <summary>The size mapped by a last-level entry (Go: PageSize).</summary>
    public static ulong PageSize() => PteSize;

    /// <summary>Makes later PageTables use 4-level paging even if the host supports LA57.</summary>
    public static void DisableLA57() => s_la57Enabled = false;

    internal static bool La57Enabled
    {
        get => s_la57Enabled;
        set => s_la57Enabled = value;
    }

    /// <summary>Restores the 4-level address constants, for tests.</summary>
    internal static void ResetLayout()
    {
        LowerTop = 0x00007fffffffffff;
        UpperBottom = 0xffff800000000000;
        PgdShift = 39;
        PgdMask = 0x1ffUL << 39;
        PgdSize = 1UL << 39;
    }

    internal static bool HostHasLA57()
    {
        if (ForceLA57 is bool f)
        {
            return f;
        }
        // CPUID.(EAX=07H, ECX=0):ECX[bit 16] (Go: cpuid.X86FeatureLA57).
        return X86Base.IsSupported && ((X86Base.CpuId(7, 0).Ecx >> 16) & 1) != 0;
    }

    /// <summary>Returns the next address after start aligned to size (Go: next).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static ulong Next(ulong start, ulong size) => (start & ~(size - 1)) + size;

    /// <summary>Returns the next size boundary after addr, or end if that comes first (Go: addrEnd).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static ulong AddrEnd(ulong addr, ulong end, ulong size)
    {
        ulong next = (addr + size) & ~(size - 1);
        return next < addr || next > end ? end : next;
    }
}

/// <summary>x86 mapping options (Go: pagetables.MapOpts).</summary>
public readonly record struct MapOpts(AccessType AccessType, bool Global, bool User, MemoryType MemoryType);

/// <summary>A page table entry (Go: pagetables.PTE). Use it through a reference into a PTEs page.</summary>
public struct PTE
{
    internal ulong V;

    /// <summary>The raw entry.</summary>
    public ulong Value => Volatile.Read(ref V);

    /// <summary>Clears the entry, including the super page bit.</summary>
    public void Clear() => Volatile.Write(ref V, 0);

    /// <summary>Reports whether the entry is present.</summary>
    public bool Valid() => (Volatile.Read(ref V) & Pagetables.Present) != 0;

    /// <summary>Returns the options of the entry.</summary>
    public MapOpts Opts()
    {
        ulong v = Volatile.Read(ref V);
        return new MapOpts(
            new AccessType((v & Pagetables.Present) != 0, (v & Pagetables.Writable) != 0, (v & Pagetables.ExecuteDisable) == 0),
            (v & Pagetables.Global) != 0,
            (v & Pagetables.User) != 0,
            (MemoryType)((v >> Pagetables.WriteThroughShift) & Pagetables.PatIndexMask));
    }

    /// <summary>Marks an invalid entry as a super page. Throws if the entry is valid.</summary>
    public void SetSuper()
    {
        if (Valid())
        {
            Throw.Panic("SetSuper called on valid page!");
        }
        Volatile.Write(ref V, Pagetables.Super);
    }

    /// <summary>Reports whether the entry is a super page.</summary>
    public bool IsSuper() => (Volatile.Read(ref V) & Pagetables.Super) != 0;

    /// <summary>Sets the entry to map addr with opts, keeping the super page bit.</summary>
    public void Set(ulong addr, MapOpts opts)
    {
        if (!opts.AccessType.Any())
        {
            Clear();
            return;
        }
        ulong v = (addr & ~Pagetables.OptionMask) | Pagetables.Present | Pagetables.Accessed;
        if (opts.User)
        {
            v |= Pagetables.User;
        }
        if (opts.Global)
        {
            v |= Pagetables.Global;
        }
        if (!opts.AccessType.Execute)
        {
            v |= Pagetables.ExecuteDisable;
        }
        if (opts.AccessType.Write)
        {
            v |= Pagetables.Writable | Pagetables.Dirty;
        }
        v |= ((ulong)opts.MemoryType & Pagetables.PatIndexMask) << Pagetables.WriteThroughShift;
        if (IsSuper())
        {
            v |= Pagetables.Super;
        }
        Volatile.Write(ref V, v);
    }

    /// <summary>Points the entry at the next-level page ptes, clearing the super bit.</summary>
    internal void SetPageTable(PageTables pt, PTEs ptes)
    {
        ulong addr = pt.Allocator.PhysicalFor(ptes);
        if ((addr & ~Pagetables.OptionMask) != addr)
        {
            Throw.Panic("unaligned physical address!");
        }
        Volatile.Write(ref V, addr | Pagetables.Present | Pagetables.User | Pagetables.Writable | Pagetables.Accessed | Pagetables.Dirty | ((ulong)MemoryType.WriteBack << Pagetables.WriteThroughShift));
    }

    /// <summary>The mapped address. Meaningful only when Valid.</summary>
    public ulong Address() => Volatile.Read(ref V) & ~Pagetables.OptionMask;
}

/// <summary>
/// A page table page (Go: pagetables.PTEs): a view of 512 entries in
/// page-aligned memory at a host address, with the physical address that the
/// page tables use for it.
/// </summary>
public sealed class PTEs
{
    private readonly nint _host;

    // Keeps the memory at _host alive and pinned, when the memory is managed.
    private readonly object? _owner;

    /// <summary>The physical address of the page.</summary>
    internal ulong Physical;

    /// <summary>A view of the page at host, with the given physical address.</summary>
    public PTEs(nint host, ulong physical, object? owner)
    {
        _host = host;
        Physical = physical;
        _owner = owner;
    }

    /// <summary>A zeroed page in pinned memory, with physical address 0.</summary>
    public static PTEs NewPinned()
    {
        nint host = PinnedPageSlab.Pages4K.Allocate(out object owner);
        return new PTEs(host, 0, owner);
    }

    /// <summary>The host address of the entries.</summary>
    public nint Host => _host;

    /// <summary>The physical address of the page.</summary>
    public ulong PhysicalAddress => Physical;

    /// <summary>
    /// The entry at i. Remarks: the check against the entry count bounds the
    /// Unsafe.Add offset to the page at the host address.
    /// </summary>
    public ref PTE this[int i]
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get
        {
            if ((uint)i >= Pagetables.EntriesPerPage)
            {
                Throw.Index();
            }
            // i is below the entry count of the page at _host, checked above.
            return ref Unsafe.Add(ref HostMemory.Ref<PTE>(_host), (nint)(uint)i);
        }
    }

    /// <summary>All entries.</summary>
    public Span<PTE> AsSpan() => MemoryMarshal.Cast<byte, PTE>(HostMemory.Span(_host, Pagetables.EntriesPerPage * 8));

    internal object? Owner => _owner;
}

/// <summary>Allocates and maps page table pages (Go: pagetables.Allocator). May be called concurrently.</summary>
public interface IAllocator
{
    /// <summary>Returns a zeroed page table page.</summary>
    PTEs NewPTEs();

    /// <summary>Returns the physical address of ptes.</summary>
    ulong PhysicalFor(PTEs ptes);

    /// <summary>Returns the page at physical.</summary>
    PTEs LookupPTEs(ulong physical);

    /// <summary>Marks ptes free; Recycle makes it available again.</summary>
    void FreePTEs(PTEs ptes);

    /// <summary>Makes freed pages available.</summary>
    void Recycle();
}

/// <summary>
/// A trivial allocator (Go: pagetables.RuntimeAllocator). Physical addresses
/// are synthetic and come from a <see cref="PteAddressSpace{T}"/>.
/// </summary>
public sealed class RuntimeAllocator : IAllocator
{
    private readonly PteSpace _space;
    private readonly List<PTEs> _pool = [];
    private readonly List<PTEs> _freed = [];

    /// <summary>An allocator over the shared address space (Go: NewRuntimeAllocator).</summary>
    public RuntimeAllocator()
        : this(PteSpace.Shared)
    {
    }

    /// <summary>An allocator over space.</summary>
    public RuntimeAllocator(PteSpace space) => _space = space;

    /// <summary>The address space of the allocator.</summary>
    public PteSpace Space => _space;

    /// <summary>The number of pooled pages.</summary>
    public int PoolCount => _pool.Count;

    /// <summary>The number of freed pages awaiting Recycle.</summary>
    public int FreedCount => _freed.Count;

    /// <inheritdoc/>
    public void Recycle()
    {
        _pool.AddRange(_freed);
        _freed.Clear();
    }

    /// <summary>Empties the pool and releases the addresses of its pages.</summary>
    public void Drain()
    {
        Recycle();
        foreach (PTEs p in _pool)
        {
            _space.Unregister(p.Physical);
        }
        _pool.Clear();
    }

    /// <inheritdoc/>
    public PTEs NewPTEs()
    {
        int n = _pool.Count;
        if (n > 0)
        {
            PTEs p = _pool[n - 1];
            _pool.RemoveAt(n - 1);
            return p;
        }
        PTEs ptes = PTEs.NewPinned();
        ptes.Physical = _space.Register(ptes);
        return ptes;
    }

    /// <inheritdoc/>
    public ulong PhysicalFor(PTEs ptes) => ptes.Physical;

    /// <inheritdoc/>
    public PTEs LookupPTEs(ulong physical) => _space.Lookup(physical);

    /// <inheritdoc/>
    public void FreePTEs(PTEs ptes) => _freed.Add(ptes);
}

/// <summary>A set of page tables (Go: pagetables.PageTables).</summary>
public sealed class PageTables
{
    internal PTEs Root = null!;
    internal ulong RootPhysical;
    internal PageTables? UpperSharedPageTables;
    internal ulong UpperStart;
    internal bool ReadOnlySharedValue;
    internal bool LargeAddressesEnabled;

    /// <summary>Allocates page table pages.</summary>
    public IAllocator Allocator { get; private set; } = null!;

    /// <summary>The physical address of the root page.</summary>
    public ulong RootPhysicalAddress => RootPhysical;

    /// <summary>Whether the tables use 5-level paging.</summary>
    public bool LargeAddresses => LargeAddressesEnabled;

    /// <summary>Initializes the tables with a new root page (Go: Init).</summary>
    public void Init(IAllocator allocator)
    {
        Allocator = allocator;
        Root = allocator.NewPTEs();
        RootPhysical = allocator.PhysicalFor(Root);
    }

    /// <summary>
    /// Returns new tables whose addresses from upperStart on come from the
    /// read-only shared tables upper (Go: NewWithUpper).
    /// </summary>
    public static PageTables NewWithUpper(IAllocator a, PageTables? upper, ulong upperStart)
    {
        var p = new PageTables();
        p.Init(a);
        if (upper is not null)
        {
            if (!upper.ReadOnlySharedValue)
            {
                Throw.Panic("Only read-only shared pagetables can be used as upper");
            }
            p.UpperSharedPageTables = upper;
            p.UpperStart = upperStart;
        }
        p.InitArch(a);
        return p;
    }

    /// <summary>Returns new tables (Go: New).</summary>
    public static PageTables New(IAllocator a) => NewWithUpper(a, null, 0);

    /// <summary>Enables 5-level paging if possible and clones the shared upper half (Go: InitArch).</summary>
    public void InitArch(IAllocator allocator)
    {
        if (Pagetables.La57Enabled && Pagetables.HostHasLA57())
        {
            LargeAddressesEnabled = true;
            Pagetables.LowerTop = 0x00FFFFFFFFFFFFFF;
            Pagetables.UpperBottom = 0xFF00000000000000;
            Pagetables.PgdShift = 48;
            Pagetables.PgdMask = 0x1ffUL << 48;
            Pagetables.PgdSize = 1UL << 48;
        }
        if (UpperSharedPageTables is not null)
        {
            CloneUpperShared();
        }
    }

    private static ulong PgdIndex(ulong upperStart)
    {
        if ((upperStart & (Pagetables.PgdSize - 1)) != 0)
        {
            Throw.Panic("upperStart should be pgd size aligned");
        }
        if (upperStart >= Pagetables.UpperBottom)
        {
            return (Pagetables.EntriesPerPage / 2) + ((upperStart - Pagetables.UpperBottom) >> Pagetables.PgdShift);
        }
        if (upperStart < Pagetables.LowerTop)
        {
            return upperStart >> Pagetables.PgdShift;
        }
        Throw.Panic("upperStart should be in canonical range");
        return 0;
    }

    private void CloneUpperShared()
    {
        int start = (int)PgdIndex(UpperStart);
        UpperSharedPageTables!.Root.AsSpan()[start..].CopyTo(Root.AsSpan()[start..]);
    }

    /// <summary>Marks the tables read-only so that they can be shared as an upper half.</summary>
    public void MarkReadOnlyShared() => ReadOnlySharedValue = true;

    /// <summary>Reads the first root entry so that the root page is resident (Go: PrefaultRootTable).</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    public PTE PrefaultRootTable() => Root[0];

    /// <summary>Returns the CR3 value for these tables (Go: CR3).</summary>
    public ulong CR3(bool noFlush, ushort pcid)
    {
        const ulong noFlushBit = 0x8000000000000000;
        if (noFlush && pcid != 0)
        {
            return noFlushBit | RootPhysical | pcid;
        }
        return RootPhysical | pcid;
    }

    /// <summary>
    /// Maps [addr, addr+length) to physical with opts. Returns true if the
    /// range held a different mapping. addr and length must be page-aligned.
    /// </summary>
    public bool Map(Addr addr, ulong length, MapOpts opts, ulong physical)
    {
        ulong a = addr.Value;
        if (ReadOnlySharedValue)
        {
            Throw.Panic("Should not modify read-only shared pagetables.");
        }
        if (a + length < a)
        {
            Throw.Panic("addr & length overflow");
        }
        if (UpperSharedPageTables is not null)
        {
            if (a >= UpperStart)
            {
                return false;
            }
            if (a + length > UpperStart)
            {
                length = UpperStart - a;
            }
        }
        var w = new Walker<MapVisitor>(this, new MapVisitor { Target = a, Physical = physical, Opts = opts });
        w.IterateRange(a, a + length);
        return w.Visitor.Prev;
    }

    /// <summary>Unmaps [addr, addr+length). Returns true if anything was mapped.</summary>
    public bool Unmap(Addr addr, ulong length)
    {
        ulong a = addr.Value;
        if (ReadOnlySharedValue)
        {
            Throw.Panic("Should not modify read-only shared pagetables.");
        }
        if (a + length < a)
        {
            Throw.Panic("addr & length overflow");
        }
        if (UpperSharedPageTables is not null)
        {
            if (a >= UpperStart)
            {
                return false;
            }
            if (a + length > UpperStart)
            {
                length = UpperStart - a;
            }
        }
        var w = new Walker<UnmapVisitor>(this, default);
        w.IterateRange(a, a + length);
        return w.Visitor.Count > 0;
    }

    /// <summary>Reports whether nothing is mapped in [addr, addr+length).</summary>
    public bool IsEmpty(Addr addr, ulong length)
    {
        var w = new Walker<EmptyVisitor>(this, default);
        w.IterateRange(addr.Value, addr.Value + length);
        return w.Visitor.Count == 0;
    }

    /// <summary>
    /// Returns the mapping of addr, or with findFirst the first mapping at
    /// or after addr. Size is zero if there is none.
    /// </summary>
    public (Addr Virtual, ulong Physical, ulong Size, MapOpts Opts) Lookup(Addr addr, bool findFirst)
    {
        const ulong mask = Pagetables.PteSize - 1;
        ulong a = addr.Value & ~mask;
        var w = new Walker<LookupVisitor>(this, new LookupVisitor { Target = a, FindFirst = findFirst });
        ulong end = ~0UL & ~mask;
        if (!findFirst)
        {
            end = a + 1;
        }
        w.IterateRange(a, end);
        return (w.Visitor.Target, w.Visitor.Physical, w.Visitor.Size, w.Visitor.Opts);
    }
}

/// <summary>A walk callback (Go: pagetables.Visitor), specialized per struct.</summary>
internal interface IVisitor
{
    /// <summary>Whether entries in the range must be allocated.</summary>
    static abstract bool RequiresAlloc { get; }

    /// <summary>Whether huge entries in the range must be split.</summary>
    static abstract bool RequiresSplit { get; }

    /// <summary>Visits one entry; returns false to stop.</summary>
    bool Visit(ulong start, ref PTE pte, ulong align);
}

internal struct MapVisitor : IVisitor
{
    public ulong Target;
    public ulong Physical;
    public MapOpts Opts;
    public bool Prev;

    public static bool RequiresAlloc => true;

    public static bool RequiresSplit => true;

    public bool Visit(ulong start, ref PTE pte, ulong align)
    {
        ulong p = Physical + (start - Target);
        if (pte.Valid() && (pte.Address() != p || pte.Opts() != Opts))
        {
            Prev = true;
        }
        if ((p & align) != 0)
        {
            // A smaller granule follows; zap any existing entry.
            pte.Clear();
            return true;
        }
        pte.Set(p, Opts);
        return true;
    }
}

internal struct UnmapVisitor : IVisitor
{
    public long Count;

    public static bool RequiresAlloc => false;

    public static bool RequiresSplit => true;

    public bool Visit(ulong start, ref PTE pte, ulong align)
    {
        pte.Clear();
        Count++;
        return true;
    }
}

internal struct EmptyVisitor : IVisitor
{
    public long Count;

    public static bool RequiresAlloc => false;

    public static bool RequiresSplit => false;

    public bool Visit(ulong start, ref PTE pte, ulong align)
    {
        Count++;
        return true;
    }
}

internal struct LookupVisitor : IVisitor
{
    public ulong Target;
    public bool FindFirst;
    public ulong Physical;
    public ulong Size;
    public MapOpts Opts;

    public static bool RequiresAlloc => false;

    public static bool RequiresSplit => false;

    public bool Visit(ulong start, ref PTE pte, ulong align)
    {
        if (!pte.Valid())
        {
            return FindFirst;
        }
        Target = start;
        Physical = pte.Address();
        Size = align + 1;
        Opts = pte.Opts();
        return false;
    }
}

/// <summary>Walks page tables with a visitor (Go: pagetables.Walker and its generated copies).</summary>
internal struct Walker<TVisitor>(PageTables pageTables, TVisitor visitor)
    where TVisitor : struct, IVisitor
{
    private readonly PageTables _pt = pageTables;
    public TVisitor Visitor = visitor;

    /// <summary>Walks [start, end), skipping the non-canonical hole (Go: iterateRange).</summary>
    public void IterateRange(ulong start, ulong end)
    {
        if ((start & (Pagetables.PteSize - 1)) != 0)
        {
            Throw.Panic("unaligned start");
        }
        if (end < start)
        {
            Throw.Panic("start > end");
        }
        ulong lowerTop = Pagetables.LowerTop, upperBottom = Pagetables.UpperBottom;
        if (start < lowerTop)
        {
            if (end <= lowerTop)
            {
                IterateRangeCanonical(start, end);
            }
            else if (end > lowerTop && end <= upperBottom)
            {
                if (TVisitor.RequiresAlloc)
                {
                    Throw.Panic("alloc spans non-canonical range");
                }
                IterateRangeCanonical(start, lowerTop);
            }
            else
            {
                if (TVisitor.RequiresAlloc)
                {
                    Throw.Panic("alloc spans non-canonical range");
                }
                if (!IterateRangeCanonical(start, lowerTop))
                {
                    return;
                }
                IterateRangeCanonical(upperBottom, end);
            }
        }
        else if (start < upperBottom)
        {
            if (end <= upperBottom)
            {
                if (TVisitor.RequiresAlloc)
                {
                    Throw.Panic("alloc spans non-canonical range");
                }
            }
            else
            {
                if (TVisitor.RequiresAlloc)
                {
                    Throw.Panic("alloc spans non-canonical range");
                }
                IterateRangeCanonical(upperBottom, end);
            }
        }
        else
        {
            IterateRangeCanonical(start, end);
        }
    }

    private bool WalkPTEs(PTEs entries, ulong start, ulong end, out ushort clearEntries)
    {
        clearEntries = 0;
        while (start < end)
        {
            int pteIndex = (int)((start & Pagetables.PteMask) >> Pagetables.PteShift);
            ref PTE entry = ref entries[pteIndex];
            if (!entry.Valid() && !TVisitor.RequiresAlloc)
            {
                clearEntries++;
                start += Pagetables.PteSize;
                continue;
            }
            if (!Visitor.Visit(start & ~(Pagetables.PteSize - 1), ref entry, Pagetables.PteSize - 1))
            {
                return false;
            }
            if (!entry.Valid() && !TVisitor.RequiresAlloc)
            {
                clearEntries++;
            }
            start += Pagetables.PteSize;
        }
        return true;
    }

    private bool WalkPMDs(PTEs pmdEntries, ulong start, ulong end, out ushort clearEntries)
    {
        clearEntries = 0;
        while (start < end)
        {
            PTEs pteEntries;
            ulong nextBoundary = Pagetables.AddrEnd(start, end, Pagetables.PmdSize);
            int pmdIndex = (int)((start & Pagetables.PmdMask) >> Pagetables.PmdShift);
            ref PTE pmdEntry = ref pmdEntries[pmdIndex];
            if (!pmdEntry.Valid())
            {
                if (!TVisitor.RequiresAlloc)
                {
                    clearEntries++;
                    start = nextBoundary;
                    continue;
                }
                // A whole 2 MB region needs no new page: map it huge.
                if ((start & (Pagetables.PmdSize - 1)) == 0 && end - start >= Pagetables.PmdSize)
                {
                    pmdEntry.SetSuper();
                    if (!Visitor.Visit(start & ~(Pagetables.PmdSize - 1), ref pmdEntry, Pagetables.PmdSize - 1))
                    {
                        return false;
                    }
                    if (pmdEntry.Valid())
                    {
                        start = nextBoundary;
                        continue;
                    }
                }
                pteEntries = _pt.Allocator.NewPTEs();
                pmdEntry.SetPageTable(_pt, pteEntries);
            }
            else if (pmdEntry.IsSuper())
            {
                if (TVisitor.RequiresSplit && ((start & (Pagetables.PmdSize - 1)) != 0 || end < Pagetables.Next(start, Pagetables.PmdSize)))
                {
                    pteEntries = _pt.Allocator.NewPTEs();
                    ulong baseAddr = pmdEntry.Address();
                    MapOpts opts = pmdEntry.Opts();
                    for (int index = 0; index < Pagetables.EntriesPerPage; index++)
                    {
                        pteEntries[index].Set(baseAddr + (Pagetables.PteSize * (ulong)index), opts);
                    }
                    pmdEntry.SetPageTable(_pt, pteEntries);
                }
                else
                {
                    if (!Visitor.Visit(start & ~(Pagetables.PmdSize - 1), ref pmdEntry, Pagetables.PmdSize - 1))
                    {
                        return false;
                    }
                    if (!pmdEntry.Valid())
                    {
                        clearEntries++;
                    }
                    start = nextBoundary;
                    continue;
                }
            }
            else
            {
                pteEntries = _pt.Allocator.LookupPTEs(pmdEntry.Address());
            }
            if (!WalkPTEs(pteEntries, start, nextBoundary, out ushort clearPTEntries))
            {
                return false;
            }
            if (clearPTEntries == Pagetables.EntriesPerPage)
            {
                pmdEntry.Clear();
                _pt.Allocator.FreePTEs(pteEntries);
                clearEntries++;
            }
            start = nextBoundary;
        }
        return true;
    }

    private bool WalkPUDs(PTEs pudEntries, ulong start, ulong end, out ushort clearEntries)
    {
        clearEntries = 0;
        while (start < end)
        {
            PTEs pmdEntries;
            ulong nextBoundary = Pagetables.AddrEnd(start, end, Pagetables.PudSize);
            int pudIndex = (int)((start & Pagetables.PudMask) >> Pagetables.PudShift);
            ref PTE pudEntry = ref pudEntries[pudIndex];
            if (!pudEntry.Valid())
            {
                if (!TVisitor.RequiresAlloc)
                {
                    clearEntries++;
                    start = nextBoundary;
                    continue;
                }
                // A whole 1 GB region needs no new page: map it huge.
                if ((start & (Pagetables.PudSize - 1)) == 0 && end - start >= Pagetables.PudSize)
                {
                    pudEntry.SetSuper();
                    if (!Visitor.Visit(start & ~(Pagetables.PudSize - 1), ref pudEntry, Pagetables.PudSize - 1))
                    {
                        return false;
                    }
                    if (pudEntry.Valid())
                    {
                        start = nextBoundary;
                        continue;
                    }
                }
                pmdEntries = _pt.Allocator.NewPTEs();
                pudEntry.SetPageTable(_pt, pmdEntries);
            }
            else if (pudEntry.IsSuper())
            {
                if (TVisitor.RequiresSplit && ((start & (Pagetables.PudSize - 1)) != 0 || end < Pagetables.Next(start, Pagetables.PudSize)))
                {
                    pmdEntries = _pt.Allocator.NewPTEs();
                    for (int index = 0; index < Pagetables.EntriesPerPage; index++)
                    {
                        pmdEntries[index].SetSuper();
                        pmdEntries[index].Set(pudEntry.Address() + (Pagetables.PmdSize * (ulong)index), pudEntry.Opts());
                    }
                    pudEntry.SetPageTable(_pt, pmdEntries);
                }
                else
                {
                    if (!Visitor.Visit(start & ~(Pagetables.PudSize - 1), ref pudEntry, Pagetables.PudSize - 1))
                    {
                        return false;
                    }
                    if (!pudEntry.Valid())
                    {
                        clearEntries++;
                    }
                    start = nextBoundary;
                    continue;
                }
            }
            else
            {
                pmdEntries = _pt.Allocator.LookupPTEs(pudEntry.Address());
            }
            if (!WalkPMDs(pmdEntries, start, nextBoundary, out ushort clearPMDEntries))
            {
                return false;
            }
            if (clearPMDEntries == Pagetables.EntriesPerPage)
            {
                pudEntry.Clear();
                _pt.Allocator.FreePTEs(pmdEntries);
                clearEntries++;
            }
            start = nextBoundary;
        }
        return true;
    }

    private bool IterateRangeCanonical(ulong start, ulong end)
    {
        ulong pgdSize = Pagetables.PgdSize, pgdMask = Pagetables.PgdMask;
        int pgdShift = Pagetables.PgdShift;
        while (start < end)
        {
            PTEs pudEntries;
            ulong nextBoundary = Pagetables.AddrEnd(start, end, pgdSize);
            int pgdIndex = (ushort)((start & pgdMask) >> pgdShift);
            ref PTE pgdEntry = ref _pt.Root[pgdIndex];
            if (!_pt.LargeAddressesEnabled)
            {
                if (!pgdEntry.Valid())
                {
                    if (!TVisitor.RequiresAlloc)
                    {
                        start = nextBoundary;
                        continue;
                    }
                    pudEntries = _pt.Allocator.NewPTEs();
                    pgdEntry.SetPageTable(_pt, pudEntries);
                }
                else
                {
                    pudEntries = _pt.Allocator.LookupPTEs(pgdEntry.Address());
                }
                if (!WalkPUDs(pudEntries, start, nextBoundary, out ushort clearPUDEntries))
                {
                    return false;
                }
                if (clearPUDEntries == Pagetables.EntriesPerPage)
                {
                    pgdEntry.Clear();
                    _pt.Allocator.FreePTEs(pudEntries);
                }
            }
            else
            {
                PTEs p4dEntries;
                if (!pgdEntry.Valid())
                {
                    if (!TVisitor.RequiresAlloc)
                    {
                        start = nextBoundary;
                        continue;
                    }
                    p4dEntries = _pt.Allocator.NewPTEs();
                    pgdEntry.SetPageTable(_pt, p4dEntries);
                }
                else
                {
                    p4dEntries = _pt.Allocator.LookupPTEs(pgdEntry.Address());
                }
                ushort clearP4DEntries = 0;
                ulong p4dStart = start;
                ulong p4dEnd = nextBoundary;
                while (p4dStart < p4dEnd)
                {
                    ulong nextP4DBoundary = Pagetables.AddrEnd(p4dStart, p4dEnd, Pagetables.P4dSize);
                    int p4dIndex = (int)((p4dStart & Pagetables.P4dMask) >> Pagetables.P4dShift);
                    ref PTE p4dEntry = ref p4dEntries[p4dIndex];
                    if (!p4dEntry.Valid())
                    {
                        if (!TVisitor.RequiresAlloc)
                        {
                            clearP4DEntries++;
                            p4dStart = nextP4DBoundary;
                            continue;
                        }
                        pudEntries = _pt.Allocator.NewPTEs();
                        p4dEntry.SetPageTable(_pt, pudEntries);
                    }
                    else
                    {
                        pudEntries = _pt.Allocator.LookupPTEs(p4dEntry.Address());
                    }
                    if (!WalkPUDs(pudEntries, p4dStart, nextP4DBoundary, out ushort clearPUDEntries))
                    {
                        return false;
                    }
                    if (clearPUDEntries == Pagetables.EntriesPerPage)
                    {
                        p4dEntry.Clear();
                        _pt.Allocator.FreePTEs(pudEntries);
                        clearP4DEntries++;
                    }
                    p4dStart = nextP4DBoundary;
                }
                if (clearP4DEntries == Pagetables.EntriesPerPage)
                {
                    pgdEntry.Clear();
                    _pt.Allocator.FreePTEs(p4dEntries);
                }
            }
            start = nextBoundary;
        }
        return true;
    }
}

/// <summary>A PCID database (Go: pagetables.PCIDs).</summary>
public sealed class PCIDs
{
    private readonly Lock _mu = new();
    private readonly Dictionary<PageTables, ushort> _cache = new(ReferenceEqualityComparer.Instance);
    private readonly List<ushort> _avail = [];

    private PCIDs()
    {
    }

    /// <summary>
    /// Returns a database that assigns PCIDs from start on, or null if the
    /// range exceeds the PCID limit (Go: NewPCIDs).
    /// </summary>
    public static PCIDs? New(ushort start, ushort size)
    {
        if ((ushort)(start + size) > Pagetables.LimitPCID)
        {
            return null;
        }
        var p = new PCIDs();
        for (ushort pcid = start; pcid < (ushort)(start + size); pcid++)
        {
            p._avail.Add(pcid);
        }
        return p;
    }

    /// <summary>
    /// Assigns a PCID to pt. Flush is true when the PCID may hold stale
    /// translations. Returns (0, false) if none is available.
    /// </summary>
    public (ushort Pcid, bool Flush) Assign(PageTables pt)
    {
        lock (_mu)
        {
            if (_cache.TryGetValue(pt, out ushort pcid))
            {
                return (pcid, false);
            }
            int n = _avail.Count;
            if (n > 0)
            {
                pcid = _avail[n - 1];
                _avail.RemoveAt(n - 1);
                _cache[pt] = pcid;
                return (pcid, true);
            }
            // Evict an existing table. Go picks a random map entry; this
            // picks the first in enumeration order.
            foreach (KeyValuePair<PageTables, ushort> kv in _cache)
            {
                _cache.Remove(kv.Key);
                _cache[pt] = kv.Value;
                return (kv.Value, true);
            }
            return (0, false);
        }
    }

    /// <summary>Drops the assignment of pt.</summary>
    public void Drop(PageTables pt)
    {
        lock (_mu)
        {
            if (_cache.Remove(pt, out ushort pcid))
            {
                _avail.Add(pcid);
            }
        }
    }
}
