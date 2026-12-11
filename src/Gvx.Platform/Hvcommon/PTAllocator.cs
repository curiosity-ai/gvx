// Port of PagePool and PTAllocator of pkg/sentry/platform/hvcommon/
// pagetables.go. The allocator places page table pages on guest pages, so a
// page's physical address is its guest physical address.

using A64Pt = Gvx.Ring0.Pagetables.Arm64;
using X86Pt = Gvx.Ring0.Pagetables.Amd64;

namespace Gvx.Sentry.Platform.Hvcommon;

/// <summary>
/// Hands out zeroed 4K guest pages (PagePool). Go passes the page as a byte
/// slice; here it is the host address of a pinned or mapped page.
/// </summary>
public interface IPagePool
{
    /// <summary>Allocates a zeroed page and returns its host address and guest physical address.</summary>
    Exception? AllocPage(out nint page, out ulong gpa);

    /// <summary>Returns a page.</summary>
    void FreePage(nint page, ulong gpa);
}

/// <summary>
/// The architecture-neutral part of PTAllocator: owned pages by page object
/// and by guest physical address, the ready list, and the quarantine of
/// freed pages that a TLB flush must precede.
/// </summary>
public abstract class PTAllocatorBase<TPtes>
    where TPtes : class
{
    private readonly IPagePool _pool;

    // Insertion order of owned pages, so Drain frees them in a fixed order.
    private readonly Dictionary<TPtes, ulong> _owned = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<ulong, TPtes> _byGPA = [];

    /// <summary>Pages ready for NewPTEs (Ready).</summary>
    public List<TPtes> Ready { get; private set; } = [];

    /// <summary>Freed pages that wait for Recycle (Quarantine).</summary>
    public List<TPtes> Quarantine { get; private set; } = [];

    protected PTAllocatorBase(IPagePool pool) => _pool = pool;

    /// <summary>Views the page at host as a page table page with physical address gpa.</summary>
    protected abstract TPtes View(nint host, ulong gpa);

    /// <summary>The host address of a page.</summary>
    protected abstract nint HostOf(TPtes ptes);

    /// <summary>Zeroes every entry of a page.</summary>
    protected abstract void Zero(TPtes ptes);

    private Exception? Take(out TPtes? ptes)
    {
        ptes = null;
        if (_pool.AllocPage(out nint page, out ulong gpa) is { } err)
        {
            return err;
        }
        ptes = View(page, gpa);
        _owned[ptes] = gpa;
        _byGPA[gpa] = ptes;
        return null;
    }

    /// <summary>Fills the ready list to n pages (Reserve).</summary>
    public Exception? Reserve(long n)
    {
        while (Ready.Count < n)
        {
            if (Take(out TPtes? ptes) is { } err)
            {
                return err;
            }
            Ready.Add(ptes!);
        }
        return null;
    }

    /// <summary>Returns a ready page, allocating one when none is ready; throws when the pool fails (NewPTEs).</summary>
    public TPtes NewPTEs()
    {
        if (Ready.Count == 0 && Reserve(1) is { } err)
        {
            throw new InvalidOperationException($"hvcommon: allocate page-table page: {err.Message}");
        }
        int n = Ready.Count;
        TPtes ptes = Ready[n - 1];
        Ready.RemoveAt(n - 1);
        return ptes;
    }

    /// <summary>The guest physical address of a page; throws for a page of another allocator (PhysicalFor).</summary>
    public ulong PhysicalFor(TPtes ptes)
    {
        if (!_owned.TryGetValue(ptes, out ulong gpa))
        {
            throw new InvalidOperationException($"hvcommon: page-table page 0x{HostOf(ptes):x} does not belong to allocator");
        }
        return gpa;
    }

    /// <summary>The page at a guest physical address; throws when none is there (LookupPTEs).</summary>
    public TPtes LookupPTEs(ulong physical) =>
        _byGPA.TryGetValue(physical, out TPtes? ptes)
            ? ptes
            : throw new InvalidOperationException($"hvcommon: guest physical address 0x{physical:x} is not a page-table page");

    /// <summary>Quarantines a page until Recycle (FreePTEs).</summary>
    public void FreePTEs(TPtes ptes) => Quarantine.Add(ptes);

    /// <summary>Zeroes the quarantined pages and makes them ready; call after the TLB flush (Recycle).</summary>
    public void Recycle()
    {
        foreach (TPtes ptes in Quarantine)
        {
            Zero(ptes);
            Ready.Add(ptes);
        }
        Quarantine.Clear();
    }

    /// <summary>The number of quarantined pages (Quarantined).</summary>
    public int Quarantined() => Quarantine.Count;

    /// <summary>Returns every page to the pool (Drain). Go frees in map order; this frees in allocation order.</summary>
    public void Drain()
    {
        foreach ((TPtes ptes, ulong gpa) in _owned)
        {
            _pool.FreePage(HostOf(ptes), gpa);
        }
        _owned.Clear();
        _byGPA.Clear();
        Ready = [];
        Quarantine = [];
    }
}

/// <summary>A page table allocator over guest pages for amd64 page tables (PTAllocator).</summary>
public sealed class PTAllocator(IPagePool pool) : PTAllocatorBase<X86Pt.PTEs>(pool), X86Pt.IAllocator
{
    protected override X86Pt.PTEs View(nint host, ulong gpa) => new(host, gpa, null);

    protected override nint HostOf(X86Pt.PTEs ptes) => ptes.Host;

    protected override void Zero(X86Pt.PTEs ptes) => ptes.AsSpan().Clear();
}

/// <summary>A page table allocator over guest pages for arm64 page tables with the 4K granule (PTAllocator).</summary>
public sealed class A64PTAllocator(IPagePool pool) : PTAllocatorBase<A64Pt.PTEs>(pool), A64Pt.IAllocator
{
    protected override A64Pt.PTEs View(nint host, ulong gpa) => new(host, gpa, A64Pt.Granule.Granule4K, null);

    protected override nint HostOf(A64Pt.PTEs ptes) => ptes.Host;

    protected override void Zero(A64Pt.PTEs ptes) => ptes.AsSpan().Clear();
}

public static partial class Hvcommon
{
    /// <summary>Creates an amd64 page table allocator over pool (NewPTAllocator).</summary>
    public static PTAllocator NewPTAllocator(IPagePool pool) => new(pool);
}
