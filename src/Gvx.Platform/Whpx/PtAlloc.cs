// Port of pkg/sentry/platform/whpx/ptalloc.go: the slab pool of guest
// page-table pages. A slab is 64 KiB, the allocation granularity of Windows.

using Gvx.Sentry.Platform.Hvcommon;

namespace Gvx.Sentry.Platform.Whpx;

public static partial class Whpx
{
    internal const int PtSlabPages = 16;
    internal const int PtSlabSize = PtSlabPages * PageSize;
    internal const int PtSlabShift = 16;
}

/// <summary>The pages that back guest page tables (ptPool).</summary>
internal sealed class PtPool(IBackend be, GpaAllocator gpa) : IPagePool
{
    private readonly Lock _mu = new();
    private readonly List<(nint Mem, ulong Gpa)> _slabs = [];
    private readonly List<(nint Page, ulong Gpa)> _free = [];

    /// <summary>Maps one more slab and adds its pages to the free list.</summary>
    private Exception? Grow()
    {
        if (be.AllocHost(Whpx.PtSlabSize, out nint mem) is { } err)
        {
            return new WrappedError("whpx: allocate page-table slab: " + err.Message, err);
        }
        if ((mem & (Whpx.PtSlabSize - 1)) != 0)
        {
            return ErrorChain.Join(new Exception("whpx: page-table slab is not 64 KiB aligned"), be.FreeHost(mem, Whpx.PtSlabSize));
        }
        if (gpa.AllocRunAligned(Whpx.PtSlabPages, Whpx.PtSlabPages, out ulong g) is { } aerr)
        {
            return ErrorChain.Join(aerr, be.FreeHost(mem, Whpx.PtSlabSize));
        }
        if (be.MapGPA(mem, g, Whpx.PtSlabSize, Whpx.PartitionFlags(true) & ~Whpx.MapFlagExecute) is { } merr)
        {
            return ErrorChain.Join(
                new WrappedError($"whpx: map page-table slab at 0x{g:x}: {merr.Message}", merr), be.FreeHost(mem, Whpx.PtSlabSize));
        }
        _slabs.Add((mem, g));
        for (int i = Whpx.PtSlabPages - 1; i >= 0; i--)
        {
            int off = i * Whpx.PageSize;
            _free.Add((mem + off, g + (ulong)off));
        }
        return null;
    }

    public Exception? AllocPage(out nint page, out ulong gpaOut)
    {
        lock (_mu)
        {
            if (_free.Count == 0 && Grow() is { } err)
            {
                page = 0;
                gpaOut = 0;
                return err;
            }
            (page, gpaOut) = _free[^1];
            _free.RemoveAt(_free.Count - 1);
            return null;
        }
    }

    public void FreePage(nint page, ulong gpaIn)
    {
        Gvx.Interop.HostMemory.Span(page, Whpx.PageSize).Clear();
        lock (_mu)
        {
            _free.Add((page, gpaIn));
        }
    }

    /// <summary>Unmaps and frees every slab; no virtual processor may run (release).</summary>
    internal Exception? Release()
    {
        lock (_mu)
        {
            List<Exception?> errs = [];
            foreach ((nint mem, ulong g) in _slabs)
            {
                if (be.UnmapGPA(g, Whpx.PtSlabSize) is { } err)
                {
                    errs.Add(new WrappedError($"whpx: unmap page-table slab 0x{g:x}: {err.Message}", err));
                    continue;
                }
                errs.Add(be.FreeHost(mem, Whpx.PtSlabSize));
            }
            _slabs.Clear();
            _free.Clear();
            return ErrorChain.Join([.. errs]);
        }
    }
}
