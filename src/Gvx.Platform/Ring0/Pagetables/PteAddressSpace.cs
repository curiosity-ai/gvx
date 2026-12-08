// Synthetic physical addresses for page table pages. Go's RuntimeAllocator
// (pkg/ring0/pagetables/allocator.go, allocator_unsafe.go) uses the virtual
// address of each Go-allocated page as its "physical" address and casts it
// back. Managed objects move, so the port numbers pages instead.

namespace Gvx.Ring0.Pagetables;

/// <summary>
/// Maps synthetic physical addresses to page table page objects. The nth
/// registered page gets <see cref="Base"/> + n * <see cref="Stride"/>;
/// unregistered addresses are reused last-in first-out.
/// </summary>
public sealed class PteAddressSpace<T>
    where T : class
{
    /// <summary>The address of the first page.</summary>
    public const ulong Base = 0x10000000;

    /// <summary>The distance between pages; 64 KiB fits every translation granule.</summary>
    public const ulong Stride = 0x10000;

    /// <summary>The process-wide space that RuntimeAllocators use by default.</summary>
    public static readonly PteAddressSpace<T> Shared = new();

    private readonly Lock _mu = new();
    private T?[] _pages = new T?[16];
    private int _count;
    private readonly Stack<int> _free = new();

    /// <summary>The number of addresses handed out, including unregistered ones.</summary>
    public int Count => Volatile.Read(ref _count);

    /// <summary>Assigns an address to p.</summary>
    public ulong Register(T p)
    {
        lock (_mu)
        {
            int i;
            if (_free.Count > 0)
            {
                i = _free.Pop();
            }
            else
            {
                i = _count;
                if (i == _pages.Length)
                {
                    // Readers may hold the old array; publish a full copy.
                    T?[] grown = new T?[i * 2];
                    Array.Copy(_pages, grown, i);
                    Volatile.Write(ref _pages, grown);
                }
                Volatile.Write(ref _count, i + 1);
            }
            Volatile.Write(ref _pages[i], p);
            return Base + ((ulong)i * Stride);
        }
    }

    /// <summary>Releases the address of a page so that a later Register reuses it.</summary>
    public void Unregister(ulong physical)
    {
        int i = Index(physical);
        lock (_mu)
        {
            Volatile.Write(ref _pages[i], null);
            _free.Push(i);
        }
    }

    /// <summary>Returns the page at physical. Throws if no page has that address.</summary>
    public T Lookup(ulong physical) =>
        Volatile.Read(ref _pages)[Index(physical)] ?? throw new ArgumentException($"no page table page at {physical:x}");

    private static int Index(ulong physical) => checked((int)((physical - Base) / Stride));
}
