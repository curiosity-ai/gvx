// Page-aligned pinned memory for page table pages. Go's RuntimeAllocator
// allocates each PTEs page on the Go heap, which never moves objects; the
// port carves pages out of pinned arrays on the pinned object heap.

using System.Runtime.InteropServices;

namespace Gvx.Ring0.Pagetables;

/// <summary>
/// Hands out zeroed, page-aligned blocks of one size from pinned chunks. A
/// block keeps its chunk alive through the owner object it returns.
/// </summary>
public sealed class PinnedPageSlab
{
    private const int PagesPerChunk = 32;

    private readonly Lock _mu = new();
    private readonly int _pageSize;
    private byte[]? _chunk;
    private nint _next;
    private int _left;

    /// <summary>A slab of pageSize blocks, aligned to pageSize.</summary>
    public PinnedPageSlab(int pageSize) => _pageSize = pageSize;

    /// <summary>The slab of 4K pages.</summary>
    public static readonly PinnedPageSlab Pages4K = new(4096);

    /// <summary>The slab of 64K pages.</summary>
    public static readonly PinnedPageSlab Pages64K = new(65536);

    /// <summary>Returns the host address of a zeroed block and the object that keeps it pinned.</summary>
    public nint Allocate(out object owner)
    {
        lock (_mu)
        {
            if (_left == 0)
            {
                _chunk = GC.AllocateArray<byte>((PagesPerChunk + 1) * _pageSize, pinned: true);
                nint start = Marshal.UnsafeAddrOfPinnedArrayElement(_chunk, 0);
                _next = (start + _pageSize - 1) & ~(nint)(_pageSize - 1);
                _left = PagesPerChunk;
            }
            nint addr = _next;
            _next += _pageSize;
            _left--;
            owner = _chunk!;
            return addr;
        }
    }
}
