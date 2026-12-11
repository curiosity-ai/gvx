// Port of pkg/sentry/platform/whpx/gpa.go: the table-zone page allocator,
// the Stage-2 adapter, and the partition memory map over hvcommon.RegionMap.

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform.Hvcommon;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;

namespace Gvx.Sentry.Platform.Whpx;

public static partial class Whpx
{
    /// <summary>A zone of the guest physical window is full (errGPAExhausted).</summary>
    internal static readonly Exception ErrGPAExhausted = new("whpx: guest physical address window is exhausted");

    /// <summary>The mapping flags of the partition; execute stays on because guest page tables enforce it (partitionFlags).</summary>
    internal static uint PartitionFlags(bool writable)
    {
        uint f = MapFlagRead | MapFlagExecute;
        if (writable)
        {
            f |= MapFlagWrite;
        }
        return f;
    }
}

/// <summary>
/// Hands out 4 KiB pages of the table zone of the guest physical window
/// (gpaAllocator). Pages live as long as the partition.
/// </summary>
internal sealed class GpaAllocator(ulong @base, ulong end)
{
    private readonly Lock _mu = new();
    private readonly ulong _end = end;
    private ulong _next = @base;

    // Pages that an aligned run skipped.
    private readonly List<ulong> _free = [];

    /// <summary>Returns one free page: skipped pages first, then the window grows.</summary>
    internal Exception? AllocPage(out ulong gpa)
    {
        lock (_mu)
        {
            if (_free.Count > 0)
            {
                gpa = _free[^1];
                _free.RemoveAt(_free.Count - 1);
                return null;
            }
            if (_next + Whpx.PageSize > _end)
            {
                gpa = 0;
                return Whpx.ErrGPAExhausted;
            }
            gpa = _next;
            _next += Whpx.PageSize;
            return null;
        }
    }

    /// <summary>Returns pages contiguous pages whose first page is a multiple of align pages; skipped pages go to the free list.</summary>
    internal Exception? AllocRunAligned(int pages, int align, out ulong gpa)
    {
        lock (_mu)
        {
            ulong alignBytes = (ulong)align * Whpx.PageSize;
            ulong start = (_next + alignBytes - 1) & ~(alignBytes - 1);
            ulong size = (ulong)pages * Whpx.PageSize;
            if (start + size > _end)
            {
                gpa = 0;
                return Whpx.ErrGPAExhausted;
            }
            for (ulong g = _next; g < start; g += Whpx.PageSize)
            {
                _free.Add(g);
            }
            _next = start + size;
            gpa = start;
            return null;
        }
    }

    /// <summary>Returns pages contiguous pages from the top of the window.</summary>
    internal Exception? AllocRun(int pages, out ulong gpa) => AllocRunAligned(pages, 1, out gpa);

    /// <summary>The state for tests: the next page and the free list.</summary>
    internal (ulong Next, ulong[] Free) StateForTest()
    {
        lock (_mu)
        {
            return (_next, [.. _free]);
        }
    }
}

/// <summary>The Stage-2 backend of the partition (whpxStage2Backend).</summary>
internal sealed class WhpxStage2Backend(IBackend be) : IStage2Backend
{
    public Exception? MapHost(ulong host, ulong gpa, ulong size, bool writable) =>
        be.MapGPA((nint)host, gpa, size, Whpx.PartitionFlags(writable));

    public Exception? UnmapGPA(ulong gpa, ulong size) => be.UnmapGPA(gpa, size);

    public bool RefusedMemory(Exception err) => false;

    public Exception? AllocCopy(ulong size, out HostBuffer? mem)
    {
        mem = null;
        return Whpx.ErrGPAExhausted;
    }

    public Exception? FreeCopy(HostBuffer mem) => null;
}

/// <summary>The owner of test mappings installed through AddressSpace.MapHost (rawHostFile).</summary>
internal sealed class RawHostFile : IChunkedFile
{
    public ulong TotalSize() => 0;

    public void IncRef(FileRange fr, uint memCgID) => throw new NotSupportedException();

    public void DecRef(FileRange fr) => throw new NotSupportedException();

    public Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs) => throw new NotSupportedException();

    public MemoryType MemoryType() => throw new NotSupportedException();

    public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => throw new NotSupportedException();

    public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => throw new NotSupportedException();

    public Errno DataFD(FileRange fr, out long fd) => throw new NotSupportedException();

    public long FD() => throw new NotSupportedException();
}

/// <summary>The Stage-2 GPA mappings of a partition (memoryMap).</summary>
internal sealed class MemoryMap
{
    internal readonly RegionMap Inner;
    private readonly RawHostFile _rawFile = new();

    internal MemoryMap(IBackend be, ulong @base, ulong end) =>
        Inner = new RegionMap(new WhpxStage2Backend(be), new RegionMapConfig
        {
            Granule = Whpx.PageSize,
            Base = @base,
            Limit = end,
            SeparateReadOnly = true,
            LogPrefix = "whpx",
            ErrClosed = Whpx.ErrClosed,
            ErrExhausted = Whpx.ErrGPAExhausted,
        });

    internal Exception? ResolveRaw(RegionUser u, nint data, ulong length, bool write, out List<GPARun>? runs)
    {
        if (length == 0)
        {
            runs = null;
            return new Exception("whpx: empty host memory slice");
        }
        HostBlock block = new((ulong)data, length, length);
        return Inner.ResolveBlocks(u, _rawFile, [block], write, out runs);
    }

    internal Exception? ResolvePinnedBlocks(RegionUser u, IFile f, ReadOnlySpan<HostBlock> blocks, bool write, out List<GPARun>? runs) =>
        Inner.ResolvePinnedBlocks(u, f, blocks, write, out runs);

    internal void FinishPin(ReadOnlySpan<GPARun> runs, List<Region>? acquired, List<Region>? dropped) =>
        Inner.FinishPin(runs, acquired, dropped);

    internal void ReleaseRegions(List<Region>? dropped) => Inner.ReleaseRegions(dropped);

    internal void Release(RegionUser u) => Inner.Release(u);

    internal Exception? Close() => Inner.Close();
}

/// <summary>The span helpers that tests and the engine share.</summary>
internal static class WhpxRuns
{
    internal static long ReserveForRuns(List<GPARun>? runs) =>
        runs is null ? HV.ReserveForRuns([]) : HV.ReserveForRuns(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(runs));
}
