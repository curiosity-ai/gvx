// Port of pkg/sentry/state/stateio/stateio.go, stateio_util.go,
// stateio_util_unsafe.go, and stateio_impl_util.go.
//
// Go passes read destinations and write sources as []byte views of mapped
// host memory and []unix.Iovec arrays. The port passes an Iovec for a single
// mapping and an Iovec[] for several; both name host memory that must stay
// mapped (and, for arrays, the array itself is pinned by the callee) until
// the completion arrives.

using System.Collections.Concurrent;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Memutil;
using Gvx.Sentry.Memmap;

namespace Gvx.Sentry.State.Stateio;

/// <summary>Thrown with Go's error text where Go's constructors return a formatted error.</summary>
public sealed class StateioException(string message, Errno errno) : IOException(message)
{
    /// <summary>The wrapped errno.</summary>
    public Errno Errno { get; } = errno;
}

/// <summary>
/// A file supporting asynchronous random reads (Go: AsyncReader). See the Go
/// documentation for the concurrency rules.
/// </summary>
public interface IAsyncReader
{
    /// <summary>Cancels or waits for inflight reads and releases resources.</summary>
    Errno Close();

    /// <summary>The largest efficient read size in bytes; strictly positive.</summary>
    ulong MaxReadBytes();

    /// <summary>The most ranges AddReadv accepts; strictly positive.</summary>
    int MaxRanges();

    /// <summary>The most parallel reads; strictly positive.</summary>
    int MaxParallel();

    /// <summary>Reports whether destinations must be registered.</summary>
    bool NeedRegisterDestinationFD();

    /// <summary>Registers the first size bytes of fd as a read destination.</summary>
    Errno RegisterDestinationFD(int fd, ulong size, ClientFileRangeSetting[]? settings, out object? df);

    /// <summary>
    /// Enqueues a read of dstFR.Length() bytes at off into dstMap, a mapping of
    /// dstFR. Preconditions: 0 &lt;= id &lt; MaxParallel(), id not inflight,
    /// 0 &lt; length &lt;= MaxReadBytes().
    /// </summary>
    void AddRead(int id, long off, object? dstFile, FileRange dstFR, Iovec dstMap);

    /// <summary>
    /// Enqueues a read of total bytes at off into dstMaps. The reader may keep
    /// dstFRs and dstMaps until the completion arrives.
    /// </summary>
    void AddReadv(int id, long off, ulong total, object? dstFile, FileRange[]? dstFRs, Iovec[] dstMaps);

    /// <summary>Waits for at least minCompletions reads and appends every completed read to cs.</summary>
    Errno Wait(List<Completion> cs, int minCompletions);
}

/// <summary>A file supporting asynchronous sequential writes (Go: AsyncWriter).</summary>
public interface IAsyncWriter
{
    /// <summary>Cancels or waits for inflight writes and releases resources. It does not flush.</summary>
    Errno Close();

    /// <summary>The largest efficient write size in bytes; strictly positive.</summary>
    ulong MaxWriteBytes();

    /// <summary>The most ranges AddWritev accepts; strictly positive.</summary>
    int MaxRanges();

    /// <summary>The most parallel writes; strictly positive.</summary>
    int MaxParallel();

    /// <summary>Reports whether sources must be registered.</summary>
    bool NeedRegisterSourceFD();

    /// <summary>Registers the first size bytes of fd as a write source.</summary>
    Errno RegisterSourceFD(int fd, ulong size, ClientFileRangeSetting[]? settings, out object? sf);

    /// <summary>Enqueues an appending write of srcFR.Length() bytes from srcMap.</summary>
    void AddWrite(int id, object? srcFile, FileRange srcFR, Iovec srcMap);

    /// <summary>Enqueues an appending write of total bytes from srcMaps.</summary>
    void AddWritev(int id, ulong total, object? srcFile, FileRange[]? srcFRs, Iovec[] srcMaps);

    /// <summary>Waits for at least minCompletions writes and appends every completed write to cs.</summary>
    Errno Wait(List<Completion> cs, int minCompletions);

    /// <summary>Hints that at least n bytes will be written in total.</summary>
    void Reserve(ulong n);

    /// <summary>Flushes buffered state after every write has completed.</summary>
    Errno Finalize();
}

/// <summary>Properties of a range in a registered client file (Go: ClientFileRangeProperty).</summary>
public enum ClientFileRangeProperty
{
    /// <summary>Makes the zero value invalid.</summary>
    PropertyInvalid,

    /// <summary>Allocations in the range should use huge pages.</summary>
    PropertyHugepage,

    /// <summary>Allocations in the range should not use huge pages.</summary>
    PropertyNoHugepage,
}

/// <summary>A property of a range in a registered client file (Go: ClientFileRangeSetting).</summary>
public record struct ClientFileRangeSetting(FileRange FileRange, ClientFileRangeProperty Property);

/// <summary>The result of a completed operation (Go: Completion).</summary>
/// <param name="ID">The id passed to AddRead, AddReadv, AddWrite, or AddWritev.</param>
/// <param name="N">The bytes transferred before Err stopped the operation.</param>
/// <param name="Err">NOERRNO unless the operation stopped early.</param>
public record struct Completion(int ID, ulong N, Errno Err);

/// <summary>
/// Mappings passed to AddRead, AddReadv, AddWrite, or AddWritev, for
/// implementations that use only the mappings (Go: LocalClientRanges). At
/// most one of Mapping and Iovecs is set.
/// </summary>
public struct LocalClientRanges
{
    /// <summary>A single mapping; valid when HasMapping is true.</summary>
    public Iovec Mapping;

    /// <summary>Whether Mapping is set (Go: Mapping != nil).</summary>
    public bool HasMapping;

    /// <summary>Several mappings, or null.</summary>
    public Iovec[]? Iovecs;

    /// <summary>Returns the number of mappings.</summary>
    public readonly int NumMappings() => HasMapping ? 1 : Iovecs?.Length ?? 0;

    /// <summary>Returns mapping i (Go: Mappings iteration).</summary>
    public readonly Iovec MappingAt(int i) => HasMapping ? Mapping : Iovecs![i];

    /// <summary>
    /// Returns ranges equivalent to r without the first n bytes. Returns no
    /// mappings if n covers every byte. A result with several mappings uses a
    /// new pinned array, as Go appends to a new slice.
    /// </summary>
    public readonly LocalClientRanges DropFirst(ulong n)
    {
        var r2 = default(LocalClientRanges);
        List<Iovec>? iovs = null;
        int count = NumMappings();
        for (int i = 0; i < count; i++)
        {
            Iovec m = MappingAt(i);
            if (m.Len <= n)
            {
                n -= m.Len;
                continue;
            }
            m = new Iovec { Base = m.Base + (nint)n, Len = m.Len - n };
            n = 0;
            if (iovs is null && i + 1 == count)
            {
                r2.Mapping = m;
                r2.HasMapping = true;
                return r2;
            }
            (iovs ??= []).Add(m);
        }
        if (iovs is not null)
        {
            r2.Iovecs = GC.AllocateUninitializedArray<Iovec>(iovs.Count, pinned: true);
            iovs.CopyTo(r2.Iovecs);
        }
        return r2;
    }
}

/// <summary>Package functions (Go: package stateio).</summary>
public static class Stateio
{
    /// <summary>Returns ranges holding one mapping (Go: LocalClientMapping).</summary>
    public static LocalClientRanges LocalClientMapping(Iovec m) => new() { Mapping = m, HasMapping = true };

    /// <summary>Returns ranges holding several mappings (Go: LocalClientMappings).</summary>
    public static LocalClientRanges LocalClientMappings(Iovec[]? iovecs) => new() { Iovecs = iovecs };

    /// <summary>Returns a span over the memory iov names (Go: SliceFromIovec).</summary>
    public static Span<byte> SliceFromIovec(Iovec iov) => HostMemory.Span(iov.Base, checked((int)iov.Len));

    /// <summary>
    /// Implements Wait by taking completions from a queue: minCompletions
    /// with blocking, then any that are ready (Go: CompletionChanWait).
    /// </summary>
    public static Errno CompletionChanWait(BlockingCollection<Completion> ch, List<Completion> cs, int minCompletions)
    {
        for (; minCompletions > 0; minCompletions--)
        {
            cs.Add(ch.Take());
        }
        while (ch.TryTake(out Completion c))
        {
            cs.Add(c);
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Creates a memory file of size bytes and maps it shared and writable
    /// (Go: CreateMappedMemoryFD). The caller closes fd after registration
    /// and unmaps the mapping with Memutil.UnmapSlice. Throws
    /// <see cref="StateioException"/> with Go's message on failure.
    /// </summary>
    public static int CreateMappedMemoryFD(string name, long size, out HostSlice mapping)
    {
        Errno err = Memutil.Memutil.CreateMemFD(name, 0, out long fd64);
        if (err != Errno.NOERRNO)
        {
            throw new StateioException($"failed to create memfd: {err.Message()}", err);
        }
        int fd = (int)fd64;
        int r = Posix.Ftruncate(fd, size);
        if (r < 0)
        {
            Posix.Close(fd);
            err = Gvx.Host.HostErrno.FromResult(r);
            throw new StateioException($"failed to truncate memfd to {size} bytes: {err.Message()}", err);
        }
        err = Memutil.Memutil.MapSlice(0, (ulong)size, Linux.PROT_READ | Linux.PROT_WRITE, Linux.MAP_SHARED, (ulong)fd, 0, out mapping);
        if (err != Errno.NOERRNO)
        {
            Posix.Close(fd);
            throw new StateioException($"failed to mmap memfd of size {size} bytes: {err.Message()}", err);
        }
        return fd;
    }

    /// <summary>An Iovec naming [off, off+len) of a mapping.</summary>
    internal static Iovec Sub(HostSlice m, long off, long len) => new() { Base = m.Address + (nint)off, Len = (ulong)len };
}

/// <summary>
/// The registration methods of readers and writers that need no client
/// registration (Go: NoRegisterClientFD).
/// </summary>
public static class NoRegisterClientFD
{
    /// <summary>Go: NoRegisterClientFD.RegisterDestinationFD and RegisterSourceFD.</summary>
    public static Errno Register(out object? f)
    {
        f = null;
        return Errno.NOERRNO;
    }
}
