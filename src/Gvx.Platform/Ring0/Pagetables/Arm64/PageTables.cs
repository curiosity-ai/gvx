// Port of pkg/ring0/pagetables for arm64: pagetables.go, allocator.go,
// pagetables_arm64.go, pagetables_arm64_4k.go, pagetables_arm64_64k.go,
// pagetables_arm64_unsafe.go, pagetables_aarch64.go, walker_generic.go,
// walker_arm64.go, and walker_arm64_64k.go. One generic walker replaces
// Go's generated per-visitor copies (walker_map_arm64.go and friends).
// PCIDs (pcids_aarch64.go) need the host ASID width from assembly and are
// not ported.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Interop;
using PteSpace = Gvx.Ring0.Pagetables.PteAddressSpace<Gvx.Ring0.Pagetables.Arm64.PTEs>;

namespace Gvx.Ring0.Pagetables.Arm64;

/// <summary>An ARM64 translation granule (Go: pagetables.granule).</summary>
public enum Granule : byte
{
    /// <summary>4 KiB pages, 4-level tables.</summary>
    Granule4K,

    /// <summary>64 KiB pages, 3-level tables.</summary>
    Granule64K,
}

/// <summary>Package-level members of pkg/ring0/pagetables on arm64.</summary>
public static class Pagetables
{
    internal const ulong LowerTop = 0x0001000000000000;
    internal const ulong UpperBottom = 0xffff000000000000;
    internal const int TtbrASIDOffset = 48;
    internal const ulong TtbrASIDMask = 0xff;

    internal const int PteShift4K = 12;
    internal const int PmdShift4K = 21;
    internal const int PudShift4K = 30;
    internal const int PgdShift4K = 39;
    internal const ulong PteMask4K = 0x1ffUL << PteShift4K;
    internal const ulong PmdMask4K = 0x1ffUL << PmdShift4K;
    internal const ulong PudMask4K = 0x1ffUL << PudShift4K;
    internal const ulong PgdMask4K = 0x1ffUL << PgdShift4K;
    internal const ulong PteSize4K = 1UL << PteShift4K;
    internal const ulong PmdSize4K = 1UL << PmdShift4K;
    internal const ulong PudSize4K = 1UL << PudShift4K;
    internal const ulong PgdSize4K = 1UL << PgdShift4K;
    internal const int EntriesPerPage4K = 512;

    internal const int PteShift64K = 16;
    internal const int PmdShift64K = 29;
    internal const int PgdShift64K = 42;
    internal const ulong PteMask64K = 0x1fffUL << PteShift64K;
    internal const ulong PmdMask64K = 0x1fffUL << PmdShift64K;
    internal const ulong PgdMask64K = 0x3fUL << PgdShift64K;
    internal const ulong PteSize64K = 1UL << PteShift64K;
    internal const ulong PmdSize64K = 1UL << PmdShift64K;
    internal const ulong PgdSize64K = 1UL << PgdShift64K;
    internal const int EntriesPerPage64K = 8192;

    // Bits in page table entries.
    internal const ulong TypeTable = 0x3;
    internal const ulong TypeSect = 0x1;
    internal const ulong TypePage = 0x3;
    internal const ulong PteValid = 0x1;
    internal const ulong PteTableBit = 0x2;
    internal const ulong PteTypeMask = 0x3;
    internal const ulong Present = PteValid | PteTableBit;
    internal const int AttrIndxShift = 2;
    internal const ulong AttrIndxMask = 0x7;
    internal const ulong User = 1UL << 6;
    internal const ulong ReadOnly = 1UL << 7;
    internal const ulong Accessed = 1UL << 10;
    internal const ulong Dbm = 1UL << 51;
    internal const ulong Writable = Dbm;
    internal const ulong Cont = 1UL << 52;
    internal const ulong Pxn = 1UL << 53;
    internal const ulong Xn = 1UL << 54;
    internal const ulong Dirty = 1UL << 55;
    internal const ulong NG = 1UL << 11;
    internal const ulong Shared = 0x3UL << 8;
    internal const ulong ExecuteDisable = Xn;
    internal const ulong OptionMask = 0xfff | (0xffffUL << 48);
    internal const ulong ProtDefault = Accessed | Shared;

    // The granule in use. It matches the host page size; only tests change it.
    private static Granule s_activeGranule = HostGranule();
    private static ulong s_pteSize = PageSizeOf(s_activeGranule);

    internal static Granule ActiveGranule => s_activeGranule;

    // Go: pteSize, a variable on arm64.
    internal static ulong PteSize => s_pteSize;

    /// <summary>The size mapped by a last-level entry, which is also a table page's size (Go: PageSize).</summary>
    public static ulong PageSize() => s_pteSize;

    /// <summary>Selects the translation granule. Go only changes it in tests.</summary>
    internal static void SetGranule(Granule g)
    {
        s_activeGranule = g;
        s_pteSize = PageSizeOf(g);
    }

    /// <summary>The page size of g (Go: granule.pageSize).</summary>
    public static ulong PageSizeOf(Granule g) => g switch
    {
        Granule.Granule4K => PteSize4K,
        Granule.Granule64K => PteSize64K,
        _ => throw new InvalidOperationException("unknown translation granule"),
    };

    private static Granule HostGranule() => (ulong)Environment.SystemPageSize switch
    {
        PteSize64K => Granule.Granule64K,
        // Go panics on other sizes; x86 hosts that test this code use 4K.
        _ => Granule.Granule4K,
    };

    /// <summary>Returns the next address after start aligned to size (Go: next).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static ulong Next(ulong start, ulong size) => (start & ~(size - 1)) + size;
}

/// <summary>ARM64 mapping options (Go: pagetables.MapOpts).</summary>
public readonly record struct MapOpts(AccessType AccessType, bool Global, bool User, MemoryType MemoryType);

/// <summary>A page table entry (Go: pagetables.PTE). Use it through a reference into a PTEs page.</summary>
public struct PTE
{
    internal ulong V;

    /// <summary>The raw entry.</summary>
    public ulong Value => Volatile.Read(ref V);

    /// <summary>Clears the entry, including the section bit.</summary>
    public void Clear() => Volatile.Write(ref V, 0);

    /// <summary>Reports whether the entry is valid.</summary>
    public bool Valid() => (Volatile.Read(ref V) & Pagetables.Present) != 0;

    /// <summary>Returns the options of the entry.</summary>
    public MapOpts Opts()
    {
        ulong v = Volatile.Read(ref V);
        return new MapOpts(
            new AccessType(true, (v & Pagetables.ReadOnly) == 0, (v & Pagetables.Xn) == 0),
            (v & Pagetables.NG) == 0,
            (v & Pagetables.User) != 0,
            (MemoryType)((v >> Pagetables.AttrIndxShift) & Pagetables.AttrIndxMask));
    }

    /// <summary>Marks an invalid entry as a section. Throws if the entry is valid.</summary>
    public void SetSect()
    {
        if (Valid())
        {
            Throw.Panic("SetSect called on valid page!");
        }
        Volatile.Write(ref V, Pagetables.TypeSect);
    }

    /// <summary>Reports whether the entry is a section.</summary>
    public bool IsSect() => (Volatile.Read(ref V) & Pagetables.PteTypeMask) == Pagetables.TypeSect;

    /// <summary>Sets the entry to map addr with opts, keeping the section type.</summary>
    public void Set(ulong addr, MapOpts opts)
    {
        ulong v = (addr & ~Pagetables.OptionMask) | Pagetables.NG | Pagetables.ReadOnly | Pagetables.ProtDefault;
        bool isSect = (Volatile.Read(ref V) & Pagetables.PteTypeMask) == Pagetables.TypeSect;
        v |= isSect ? Pagetables.TypeSect : Pagetables.TypePage;
        if (!opts.AccessType.Any())
        {
            // No access leaves the entry invalid.
            v &= ~Pagetables.PteValid;
        }
        if (opts.Global)
        {
            v &= ~Pagetables.NG;
        }
        if (opts.AccessType.Execute)
        {
            v &= ~Pagetables.ExecuteDisable;
        }
        else
        {
            v |= Pagetables.ExecuteDisable;
        }
        if (opts.AccessType.Write)
        {
            v &= ~Pagetables.ReadOnly;
        }
        if (opts.User)
        {
            v |= Pagetables.User | Pagetables.Pxn;
        }
        else
        {
            v &= ~Pagetables.User;
            if (!opts.AccessType.Execute)
            {
                v |= Pagetables.Pxn;
            }
            else
            {
                v &= ~Pagetables.Pxn;
            }
        }
        v |= ((ulong)opts.MemoryType & Pagetables.AttrIndxMask) << Pagetables.AttrIndxShift;
        Volatile.Write(ref V, v);
    }

    /// <summary>Points the entry at the next-level page ptes.</summary>
    internal void SetPageTable(PageTables pt, PTEs ptes)
    {
        ulong addr = pt.Allocator.PhysicalFor(ptes);
        if ((addr & ~Pagetables.OptionMask) != addr)
        {
            Throw.Panic("unaligned physical address!");
        }
        Volatile.Write(ref V, addr | Pagetables.TypeTable | Pagetables.ProtDefault | ((ulong)MemoryType.WriteBack << Pagetables.AttrIndxShift));
    }

    /// <summary>The mapped address. Meaningful only when Valid.</summary>
    public ulong Address() => Volatile.Read(ref V) & ~Pagetables.OptionMask;
}

/// <summary>
/// A page table page (Go: pagetables.PTEs, or ptes64K with the 64K
/// granule): a view of entries in page-aligned memory at a host address. Its
/// length follows the granule active when it was allocated.
/// </summary>
public sealed class PTEs
{
    private readonly nint _host;
    private readonly int _count;

    // Keeps the memory at _host alive and pinned, when the memory is managed.
    private readonly object? _owner;

    /// <summary>The physical address of the page.</summary>
    internal ulong Physical;

    /// <summary>A view of the page at host for granule g, with the given physical address.</summary>
    public PTEs(nint host, ulong physical, Granule g, object? owner)
    {
        _host = host;
        Physical = physical;
        _count = g == Granule.Granule64K ? Pagetables.EntriesPerPage64K : Pagetables.EntriesPerPage4K;
        _owner = owner;
    }

    /// <summary>A zeroed page for the active granule in pinned memory (Go: newPTEs).</summary>
    public static PTEs NewPinned() => NewPinned(Pagetables.ActiveGranule);

    /// <summary>A zeroed page for granule g in pinned memory.</summary>
    public static PTEs NewPinned(Granule g)
    {
        PinnedPageSlab slab = g == Granule.Granule64K ? PinnedPageSlab.Pages64K : PinnedPageSlab.Pages4K;
        nint host = slab.Allocate(out object owner);
        return new PTEs(host, 0, g, owner);
    }

    /// <summary>The host address of the entries.</summary>
    public nint Host => _host;

    /// <summary>The number of entries.</summary>
    public int Count => _count;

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
            if ((uint)i >= (uint)_count)
            {
                Throw.Index();
            }
            // i is below the entry count of the page at _host, checked above.
            return ref Unsafe.Add(ref HostMemory.Ref<PTE>(_host), (nint)(uint)i);
        }
    }

    /// <summary>All entries.</summary>
    public Span<PTE> AsSpan() => MemoryMarshal.Cast<byte, PTE>(HostMemory.Span(_host, _count * 8));

    internal object? Owner => _owner;
}

/// <summary>Allocates and maps page table pages (Go: pagetables.Allocator).</summary>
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

/// <summary>A trivial allocator with synthetic physical addresses (Go: pagetables.RuntimeAllocator).</summary>
public sealed class RuntimeAllocator : IAllocator
{
    private readonly PteSpace _space;
    private readonly List<PTEs> _pool = [];
    private readonly List<PTEs> _freed = [];

    /// <summary>An allocator over the shared address space.</summary>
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

    // Go: archPageTables, the root for kernel addresses.
    internal PTEs ArchRoot = null!;
    internal ulong ArchRootPhysical;

    internal PageTables? UpperSharedPageTables;
    internal ulong UpperStart;
    internal bool ReadOnlySharedValue;

    /// <summary>Allocates page table pages.</summary>
    public IAllocator Allocator { get; private set; } = null!;

    /// <summary>The physical address of the lower root page.</summary>
    public ulong RootPhysicalAddress => RootPhysical;

    /// <summary>Initializes the tables with a new root page (Go: Init).</summary>
    public void Init(IAllocator allocator)
    {
        Allocator = allocator;
        Root = allocator.NewPTEs();
        RootPhysical = allocator.PhysicalFor(Root);
    }

    /// <summary>Returns new tables whose upper half comes from the read-only shared tables upper (Go: NewWithUpper).</summary>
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

    /// <summary>Sets up the kernel root (Go: InitArch).</summary>
    public void InitArch(IAllocator allocator)
    {
        if (UpperSharedPageTables is not null)
        {
            if (UpperStart != Pagetables.UpperBottom)
            {
                Throw.Panic("upperStart should be the same as upperBottom");
            }
            ArchRoot = UpperSharedPageTables.ArchRoot;
            ArchRootPhysical = UpperSharedPageTables.ArchRootPhysical;
        }
        else
        {
            ArchRoot = Allocator.NewPTEs();
            ArchRootPhysical = Allocator.PhysicalFor(ArchRoot);
        }
    }

    /// <summary>Marks the tables read-only so that they can be shared as an upper half.</summary>
    public void MarkReadOnlyShared() => ReadOnlySharedValue = true;

    /// <summary>Reads the first root entry so that the root page is resident (Go: PrefaultRootTable).</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    public PTE PrefaultRootTable() => Root[0];

    /// <summary>Translation table base register 0 (Go: TTBR0_EL1).</summary>
    public ulong TTBR0_EL1(bool noFlush, ushort asid) => RootPhysical | ((asid & Pagetables.TtbrASIDMask) << Pagetables.TtbrASIDOffset);

    /// <summary>Translation table base register 1 (Go: TTBR1_EL1).</summary>
    public ulong TTBR1_EL1(bool noFlush, ushort asid) => ArchRootPhysical | ((asid & Pagetables.TtbrASIDMask) << Pagetables.TtbrASIDOffset);

    /// <summary>Maps [addr, addr+length) to physical with opts. Returns true if the range held a different mapping.</summary>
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

    /// <summary>Returns the mapping of addr, or with findFirst the first mapping at or after addr.</summary>
    public (Addr Virtual, ulong Physical, ulong Size, MapOpts Opts) Lookup(Addr addr, bool findFirst)
    {
        ulong mask = Pagetables.PteSize - 1;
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
    static abstract bool RequiresAlloc { get; }

    static abstract bool RequiresSplit { get; }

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
        const ulong lowerTop = Pagetables.LowerTop, upperBottom = Pagetables.UpperBottom;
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

    private bool IterateRangeCanonical(ulong start, ulong end)
    {
        switch (Pagetables.ActiveGranule)
        {
            case Granule.Granule64K:
                return IterateRangeCanonical64K(start, end);
            case Granule.Granule4K:
                break;
            default:
                Throw.Panic("unknown translation granule");
                break;
        }

        PTEs pgdEntryIndex = start >= Pagetables.UpperBottom ? _pt.ArchRoot : _pt.Root;
        for (int pgdIndex = (ushort)((start & Pagetables.PgdMask4K) >> Pagetables.PgdShift4K); start < end && pgdIndex < Pagetables.EntriesPerPage4K; pgdIndex++)
        {
            ref PTE pgdEntry = ref pgdEntryIndex[pgdIndex];
            PTEs pudEntries;
            if (!pgdEntry.Valid())
            {
                if (!TVisitor.RequiresAlloc)
                {
                    start = Pagetables.Next(start, Pagetables.PgdSize4K);
                    continue;
                }
                pudEntries = _pt.Allocator.NewPTEs();
                pgdEntry.SetPageTable(_pt, pudEntries);
            }
            else
            {
                pudEntries = _pt.Allocator.LookupPTEs(pgdEntry.Address());
            }

            ushort clearPUDEntries = 0;
            for (int pudIndex = (ushort)((start & Pagetables.PudMask4K) >> Pagetables.PudShift4K); start < end && pudIndex < Pagetables.EntriesPerPage4K; pudIndex++)
            {
                ref PTE pudEntry = ref pudEntries[pudIndex];
                PTEs pmdEntries;
                if (!pudEntry.Valid())
                {
                    if (!TVisitor.RequiresAlloc)
                    {
                        clearPUDEntries++;
                        start = Pagetables.Next(start, Pagetables.PudSize4K);
                        continue;
                    }
                    if ((start & (Pagetables.PudSize4K - 1)) == 0 && end - start >= Pagetables.PudSize4K)
                    {
                        pudEntry.SetSect();
                        if (!Visitor.Visit(start, ref pudEntry, Pagetables.PudSize4K - 1))
                        {
                            return false;
                        }
                        if (pudEntry.Valid())
                        {
                            start = Pagetables.Next(start, Pagetables.PudSize4K);
                            continue;
                        }
                    }
                    pmdEntries = _pt.Allocator.NewPTEs();
                    pudEntry.SetPageTable(_pt, pmdEntries);
                }
                else if (pudEntry.IsSect())
                {
                    if (TVisitor.RequiresSplit && ((start & (Pagetables.PudSize4K - 1)) != 0 || end < Pagetables.Next(start, Pagetables.PudSize4K)))
                    {
                        pmdEntries = _pt.Allocator.NewPTEs();
                        for (int index = 0; index < Pagetables.EntriesPerPage4K; index++)
                        {
                            pmdEntries[index].SetSect();
                            pmdEntries[index].Set(pudEntry.Address() + (Pagetables.PmdSize4K * (ulong)index), pudEntry.Opts());
                        }
                        pudEntry.SetPageTable(_pt, pmdEntries);
                    }
                    else
                    {
                        if (!Visitor.Visit(start, ref pudEntry, Pagetables.PudSize4K - 1))
                        {
                            return false;
                        }
                        if (!pudEntry.Valid())
                        {
                            clearPUDEntries++;
                        }
                        start = Pagetables.Next(start, Pagetables.PudSize4K);
                        continue;
                    }
                }
                else
                {
                    pmdEntries = _pt.Allocator.LookupPTEs(pudEntry.Address());
                }

                ushort clearPMDEntries = 0;
                for (int pmdIndex = (ushort)((start & Pagetables.PmdMask4K) >> Pagetables.PmdShift4K); start < end && pmdIndex < Pagetables.EntriesPerPage4K; pmdIndex++)
                {
                    ref PTE pmdEntry = ref pmdEntries[pmdIndex];
                    PTEs pteEntries;
                    if (!pmdEntry.Valid())
                    {
                        if (!TVisitor.RequiresAlloc)
                        {
                            clearPMDEntries++;
                            start = Pagetables.Next(start, Pagetables.PmdSize4K);
                            continue;
                        }
                        if ((start & (Pagetables.PmdSize4K - 1)) == 0 && end - start >= Pagetables.PmdSize4K)
                        {
                            pmdEntry.SetSect();
                            if (!Visitor.Visit(start, ref pmdEntry, Pagetables.PmdSize4K - 1))
                            {
                                return false;
                            }
                            if (pmdEntry.Valid())
                            {
                                start = Pagetables.Next(start, Pagetables.PmdSize4K);
                                continue;
                            }
                        }
                        pteEntries = _pt.Allocator.NewPTEs();
                        pmdEntry.SetPageTable(_pt, pteEntries);
                    }
                    else if (pmdEntry.IsSect())
                    {
                        if (TVisitor.RequiresSplit && ((start & (Pagetables.PmdSize4K - 1)) != 0 || end < Pagetables.Next(start, Pagetables.PmdSize4K)))
                        {
                            pteEntries = _pt.Allocator.NewPTEs();
                            for (int index = 0; index < Pagetables.EntriesPerPage4K; index++)
                            {
                                pteEntries[index].Set(pmdEntry.Address() + (Pagetables.PteSize4K * (ulong)index), pmdEntry.Opts());
                            }
                            pmdEntry.SetPageTable(_pt, pteEntries);
                        }
                        else
                        {
                            if (!Visitor.Visit(start, ref pmdEntry, Pagetables.PmdSize4K - 1))
                            {
                                return false;
                            }
                            if (!pmdEntry.Valid())
                            {
                                clearPMDEntries++;
                            }
                            start = Pagetables.Next(start, Pagetables.PmdSize4K);
                            continue;
                        }
                    }
                    else
                    {
                        pteEntries = _pt.Allocator.LookupPTEs(pmdEntry.Address());
                    }

                    ushort clearPTEEntries = 0;
                    for (int pteIndex = (ushort)((start & Pagetables.PteMask4K) >> Pagetables.PteShift4K); start < end && pteIndex < Pagetables.EntriesPerPage4K; pteIndex++)
                    {
                        ref PTE pteEntry = ref pteEntries[pteIndex];
                        if (!pteEntry.Valid() && !TVisitor.RequiresAlloc)
                        {
                            clearPTEEntries++;
                            start += Pagetables.PteSize4K;
                            continue;
                        }
                        if (!Visitor.Visit(start, ref pteEntry, Pagetables.PteSize4K - 1))
                        {
                            return false;
                        }
                        if (!pteEntry.Valid())
                        {
                            if (TVisitor.RequiresAlloc)
                            {
                                Throw.Panic("PTE not set after iteration with requiresAlloc!");
                            }
                            clearPTEEntries++;
                        }
                        start += Pagetables.PteSize4K;
                    }
                    if (clearPTEEntries == Pagetables.EntriesPerPage4K)
                    {
                        pmdEntry.Clear();
                        _pt.Allocator.FreePTEs(pteEntries);
                        clearPMDEntries++;
                    }
                }
                if (clearPMDEntries == Pagetables.EntriesPerPage4K)
                {
                    pudEntry.Clear();
                    _pt.Allocator.FreePTEs(pmdEntries);
                    clearPUDEntries++;
                }
            }
            if (clearPUDEntries == Pagetables.EntriesPerPage4K)
            {
                pgdEntry.Clear();
                _pt.Allocator.FreePTEs(pudEntries);
            }
        }
        return true;
    }

    // Go: iterateRangeCanonical64K, a 3-level walk (PGD, PMD, PTE).
    private bool IterateRangeCanonical64K(ulong start, ulong end)
    {
        PTEs pgdEntryIndex = start >= Pagetables.UpperBottom ? _pt.ArchRoot : _pt.Root;
        for (int pgdIndex = (ushort)((start & Pagetables.PgdMask64K) >> Pagetables.PgdShift64K); start < end && pgdIndex < Pagetables.EntriesPerPage64K; pgdIndex++)
        {
            ref PTE pgdEntry = ref pgdEntryIndex[pgdIndex];
            PTEs pmdEntries;
            if (!pgdEntry.Valid())
            {
                if (!TVisitor.RequiresAlloc)
                {
                    start = Pagetables.Next(start, Pagetables.PgdSize64K);
                    continue;
                }
                pmdEntries = _pt.Allocator.NewPTEs();
                pgdEntry.SetPageTable(_pt, pmdEntries);
            }
            else
            {
                pmdEntries = _pt.Allocator.LookupPTEs(pgdEntry.Address());
            }

            ushort clearPMDEntries = 0;
            for (int pmdIndex = (ushort)((start & Pagetables.PmdMask64K) >> Pagetables.PmdShift64K); start < end && pmdIndex < Pagetables.EntriesPerPage64K; pmdIndex++)
            {
                ref PTE pmdEntry = ref pmdEntries[pmdIndex];
                PTEs pteEntries;
                if (!pmdEntry.Valid())
                {
                    if (!TVisitor.RequiresAlloc)
                    {
                        clearPMDEntries++;
                        start = Pagetables.Next(start, Pagetables.PmdSize64K);
                        continue;
                    }
                    if ((start & (Pagetables.PmdSize64K - 1)) == 0 && end - start >= Pagetables.PmdSize64K)
                    {
                        pmdEntry.SetSect();
                        if (!Visitor.Visit(start, ref pmdEntry, Pagetables.PmdSize64K - 1))
                        {
                            return false;
                        }
                        if (pmdEntry.Valid())
                        {
                            start = Pagetables.Next(start, Pagetables.PmdSize64K);
                            continue;
                        }
                    }
                    pteEntries = _pt.Allocator.NewPTEs();
                    pmdEntry.SetPageTable(_pt, pteEntries);
                }
                else if (pmdEntry.IsSect())
                {
                    if (TVisitor.RequiresSplit && ((start & (Pagetables.PmdSize64K - 1)) != 0 || end < Pagetables.Next(start, Pagetables.PmdSize64K)))
                    {
                        pteEntries = _pt.Allocator.NewPTEs();
                        for (int index = 0; index < Pagetables.EntriesPerPage64K; index++)
                        {
                            pteEntries[index].Set(pmdEntry.Address() + (Pagetables.PteSize64K * (ulong)index), pmdEntry.Opts());
                        }
                        pmdEntry.SetPageTable(_pt, pteEntries);
                    }
                    else
                    {
                        if (!Visitor.Visit(start, ref pmdEntry, Pagetables.PmdSize64K - 1))
                        {
                            return false;
                        }
                        if (!pmdEntry.Valid())
                        {
                            clearPMDEntries++;
                        }
                        start = Pagetables.Next(start, Pagetables.PmdSize64K);
                        continue;
                    }
                }
                else
                {
                    pteEntries = _pt.Allocator.LookupPTEs(pmdEntry.Address());
                }

                ushort clearPTEEntries = 0;
                for (int pteIndex = (ushort)((start & Pagetables.PteMask64K) >> Pagetables.PteShift64K); start < end && pteIndex < Pagetables.EntriesPerPage64K; pteIndex++)
                {
                    ref PTE pteEntry = ref pteEntries[pteIndex];
                    if (!pteEntry.Valid() && !TVisitor.RequiresAlloc)
                    {
                        clearPTEEntries++;
                        start += Pagetables.PteSize64K;
                        continue;
                    }
                    if (!Visitor.Visit(start, ref pteEntry, Pagetables.PteSize64K - 1))
                    {
                        return false;
                    }
                    if (!pteEntry.Valid())
                    {
                        if (TVisitor.RequiresAlloc)
                        {
                            Throw.Panic("PTE not set after iteration with requiresAlloc!");
                        }
                        clearPTEEntries++;
                    }
                    start += Pagetables.PteSize64K;
                }
                if (clearPTEEntries == Pagetables.EntriesPerPage64K)
                {
                    pmdEntry.Clear();
                    _pt.Allocator.FreePTEs(pteEntries);
                    clearPMDEntries++;
                }
            }
            if (clearPMDEntries == Pagetables.EntriesPerPage64K)
            {
                pgdEntry.Clear();
                _pt.Allocator.FreePTEs(pmdEntries);
            }
        }
        return true;
    }
}
