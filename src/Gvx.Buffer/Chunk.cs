// Port of pkg/buffer/chunk.go and the chunkRefs instantiation in
// pkg/buffer/chunk_refs.go (template pkg/refs/refs_template.go).
//
// refs.Register leak checking is not ported; see docs/port/divergences.md.

using System.Runtime.CompilerServices;

namespace Gvx;

/// <summary>A reference-counted slice of pooled memory (buffer.chunk).</summary>
internal sealed class Chunk
{
    /// <summary>log2 of the first size class.</summary>
    internal const int BaseChunkSizeLog2 = 6;

    /// <summary>Size of the first size class (64 bytes).</summary>
    internal const int BaseChunkSize = 1 << BaseChunkSizeLog2;

    /// <summary>Number of size classes. Each class doubles the previous one.</summary>
    internal const int NumPools = 11;

    /// <summary>Largest pooled chunk (64 KiB); larger chunks come from the heap.</summary>
    internal const int MaxChunkSize = BaseChunkSize << (NumPools - 1);

    private static readonly TieredPool<Chunk>[] s_pools = CreatePools();

    /// <summary>The chunk memory. Its length is the chunk capacity.</summary>
    internal byte[] Data;

    // [32-bit speculative references]:[32-bit real references], as in chunkRefs.
    private long _refCount;

    private Chunk(int size) => Data = new byte[size];

    private static TieredPool<Chunk>[] CreatePools()
    {
        var pools = new TieredPool<Chunk>[NumPools];
        for (int i = 0; i < NumPools; i++)
        {
            int size = BaseChunkSize << i;
            // Bound each thread to about 256 KiB and the shared tier to about 4 MiB per class.
            pools[i] = new TieredPool<Chunk>(Math.Clamp((256 << 10) / size, 4, 64), Math.Clamp((4 << 20) / size, 32, 1024));
        }
        return pools;
    }

    /// <summary>Returns the size class for size (getChunkPool). Precondition: 0 &lt;= size.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static int PoolIndex(int size)
    {
        int idx = 0;
        if (size > BaseChunkSize)
        {
            idx = Bits.MostSignificantOne64((ulong)size >> BaseChunkSizeLog2);
            if (size > 1 << (idx + BaseChunkSizeLog2))
            {
                idx++;
            }
        }
        if (idx >= NumPools)
        {
            ThrowNoPool(size);
        }
        return idx;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowNoPool(int size) =>
        throw new InvalidOperationException($"pool for chunk size {size} does not exist");

    /// <summary>
    /// Returns a chunk with capacity at least size and one reference (newChunk).
    /// Bytes from clearFrom to the end are zero; Go zeroes the whole chunk, and
    /// callers pass the length they overwrite at once.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static Chunk New(int size, int clearFrom = 0)
    {
        Chunk c;
        if (size > MaxChunkSize)
        {
            c = new Chunk(size);
        }
        else
        {
            int idx = PoolIndex(size);
            Chunk? pooled = s_pools[idx].Get();
            if (pooled is null)
            {
                c = new Chunk(BaseChunkSize << idx);
            }
            else
            {
                c = pooled;
                if (clearFrom < c.Data.Length)
                {
                    c.Data.AsSpan(clearFrom).Clear();
                }
            }
        }
        c._refCount = 1;
        return c;
    }

    /// <summary>Current reference count (ReadRefs). Racy without external synchronization.</summary>
    internal long ReadRefs() => Volatile.Read(ref _refCount);

    /// <summary>Reports whether another view holds this chunk (View.sharesChunk).</summary>
    internal bool IsShared
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => Volatile.Read(ref _refCount) > 1;
    }

    /// <summary>Adds a reference.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void IncRef()
    {
        long v = Interlocked.Increment(ref _refCount);
        if (v <= 1)
        {
            ThrowIncRef();
        }
    }

    /// <summary>Adds a reference unless the chunk was already freed.</summary>
    internal bool TryIncRef()
    {
        const long speculativeRef = 1L << 32;
        if ((int)Interlocked.Add(ref _refCount, speculativeRef) == 0)
        {
            Interlocked.Add(ref _refCount, -speculativeRef);
            return false;
        }
        Interlocked.Add(ref _refCount, -speculativeRef + 1);
        return true;
    }

    /// <summary>Drops a reference and returns the chunk to its pool at zero.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void DecRef()
    {
        long v = Interlocked.Decrement(ref _refCount);
        if (v <= 0)
        {
            if (v < 0)
            {
                ThrowDecRef();
            }
            Destroy();
        }
    }

    private void Destroy()
    {
        if (Data.Length > MaxChunkSize)
        {
            Data = [];
            return;
        }
        s_pools[PoolIndex(Data.Length)].Put(this);
    }

    /// <summary>Returns a new chunk of the same size holding a copy of the data.</summary>
    internal Chunk Clone()
    {
        // The copy overwrites every byte, so the pooled chunk need not be cleared.
        Chunk cpy = New(Data.Length, clearFrom: Data.Length);
        Data.AsSpan().CopyTo(cpy.Data);
        return cpy;
    }

    /// <summary>Pooled chunks of the size class that holds size (tests only).</summary>
    internal static int PooledForTesting(int size) => s_pools[PoolIndex(size)].CountForTesting();

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ThrowIncRef() =>
        throw new InvalidOperationException($"Incrementing non-positive count {RuntimeHelpers.GetHashCode(this):x} on buffer.chunk");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ThrowDecRef() =>
        throw new InvalidOperationException($"Decrementing non-positive ref count {RuntimeHelpers.GetHashCode(this):x}, owned by buffer.chunk");
}
