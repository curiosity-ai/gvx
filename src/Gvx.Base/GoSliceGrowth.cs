// The capacity rules of Go's append (runtime/slice.go nextslicecap and
// growslice, runtime/msize.go roundupsize, runtime/sizeclasses.go). Checkpoints
// save slice capacities, so code that ports a Go append whose capacity a save
// can observe tracks the capacity with these rules.

namespace Gvx;

/// <summary>Go's slice growth (go1.24).</summary>
public static class GoSliceGrowth
{
    // class_to_size of runtime/sizeclasses.go, without class 0.
    private static readonly int[] s_classSizes =
    [
        8, 16, 24, 32, 48, 64, 80, 96, 112, 128, 144, 160, 176, 192, 208, 224, 240, 256, 288, 320, 352, 384, 416, 448, 480, 512,
        576, 640, 704, 768, 896, 1024, 1152, 1280, 1408, 1536, 1792, 2048, 2304, 2688, 3072, 3200, 3456, 4096, 4864, 5376, 6144,
        6528, 6784, 6912, 8192, 9472, 9728, 10240, 10880, 12288, 13568, 14336, 16384, 18432, 19072, 20480, 21760, 24576, 27264,
        28672, 32768,
    ];

    private const long MaxSmallSize = 32768;
    private const long MallocHeaderSize = 8;
    private const long MinSizeForMallocHeader = 512;
    private const long PageSize = 8192;

    /// <summary>
    /// The size mallocgc allocates for a request of size bytes (roundupsize).
    /// noscan is true for objects without pointers.
    /// </summary>
    public static long RoundUpSize(long size, bool noscan)
    {
        long req = size;
        if (req <= MaxSmallSize - MallocHeaderSize)
        {
            if (!noscan && req > MinSizeForMallocHeader)
            {
                req += MallocHeaderSize;
            }
            foreach (int c in s_classSizes)
            {
                if (c >= req)
                {
                    return c - (req - size);
                }
            }
        }
        return (req + PageSize - 1) & ~(PageSize - 1);
    }

    /// <summary>
    /// The capacity of append growing a slice of capacity oldCap to newLen
    /// elements of elemSize bytes (nextslicecap, then roundupsize).
    /// </summary>
    public static long Cap(long oldCap, long newLen, long elemSize, bool noscan)
    {
        long newcap = NextCap(oldCap, newLen);
        if (elemSize == 0 || newcap == 0)
        {
            return newcap;
        }
        return RoundUpSize(newcap * elemSize, noscan) / elemSize;
    }

    private static long NextCap(long oldCap, long newLen)
    {
        long doublecap = oldCap + oldCap;
        if (newLen > doublecap)
        {
            return newLen;
        }
        const long threshold = 256;
        if (oldCap < threshold)
        {
            return doublecap;
        }
        long newcap = oldCap;
        while (true)
        {
            // Transition from growing 2x for small slices to 1.25x for large slices.
            newcap += (newcap + 3 * threshold) >> 2;
            if ((ulong)newcap >= (ulong)newLen)
            {
                return newcap;
            }
        }
    }
}
