// Port of pkg/sentry/state/stateio/fdreader.go.

using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Aio;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Memmap;
using AioFuncs = Gvx.Aio.Aio;
using AioCompletion = Gvx.Aio.Completion;

namespace Gvx.Sentry.State.Stateio;

/// <summary>One inflight read or write of a file descriptor reader or writer.</summary>
internal struct FDOp
{
    public long Off;
    public ulong Done;
    public ulong Total;
    public LocalClientRanges Ranges;

    /// <summary>Pins Ranges.Iovecs while the host reads the array.</summary>
    public GCHandle Pin;

    public void SetRanges(LocalClientRanges r)
    {
        Unpin();
        Ranges = r;
        if (r.Iovecs is not null)
        {
            Pin = GCHandle.Alloc(r.Iovecs, GCHandleType.Pinned);
        }
    }

    public void Unpin()
    {
        if (Pin.IsAllocated)
        {
            Pin.Free();
        }
    }

    public readonly nint IovecsAddress => Pin.AddrOfPinnedObject();
}

/// <summary>
/// An <see cref="IAsyncReader"/> for a host file descriptor (Go: FDReader).
/// It needs no destination registration.
/// </summary>
public sealed class FDReader : IAsyncReader
{
    private readonly int _fd;
    private readonly uint _maxReadBytes;
    private readonly uint _maxRanges;

    // A GoQueue is preferred over a LinuxQueue here since it can allocate and
    // zero destination pages in parallel.
    private readonly GoQueue _q;
    private readonly FDOp[] _inflight;
    private readonly List<AioCompletion> _cs;

    /// <summary>
    /// Returns an FDReader that reads from fd and takes ownership of it (Go:
    /// NewFDReader). MaxReadBytes and MaxRanges may be lower than requested.
    /// Throws if a limit is not positive, as Go panics.
    /// </summary>
    public FDReader(int fd, ulong maxReadBytes, int maxRanges, int maxParallel)
    {
        if (maxReadBytes <= 0)
        {
            throw new ArgumentException("invalid maxReadBytes");
        }
        if (maxRanges <= 0)
        {
            throw new ArgumentException("invalid maxRanges");
        }
        if (maxParallel <= 0)
        {
            throw new ArgumentException("invalid maxParallel");
        }
        _fd = fd;
        _maxReadBytes = (uint)Math.Min(maxReadBytes, (ulong)Linux.MAX_RW_COUNT);
        _maxRanges = (uint)Math.Min(maxRanges, Hostfd.Hostfd.MaxReadWriteIov);
        _q = GoQueue.New(maxParallel);
        _inflight = new FDOp[maxParallel];
        _cs = new List<AioCompletion>(maxParallel);
    }

    /// <inheritdoc/>
    public Errno Close()
    {
        _q.Destroy();
        for (int i = 0; i < _inflight.Length; i++)
        {
            _inflight[i].Unpin();
        }
        return Gvx.Host.HostErrno.FromResult(Posix.Close(_fd));
    }

    /// <inheritdoc/>
    public ulong MaxReadBytes() => _maxReadBytes;

    /// <inheritdoc/>
    public int MaxRanges() => (int)_maxRanges;

    /// <inheritdoc/>
    public int MaxParallel() => _inflight.Length;

    /// <inheritdoc/>
    public bool NeedRegisterDestinationFD() => false;

    /// <inheritdoc/>
    public Errno RegisterDestinationFD(int fd, ulong size, ClientFileRangeSetting[]? settings, out object? df) =>
        NoRegisterClientFD.Register(out df);

    /// <inheritdoc/>
    public void AddRead(int id, long off, object? dstFile, FileRange dstFR, Iovec dstMap)
    {
        AioFuncs.Read(_q, (ulong)id, _fd, off, dstMap.Base, (long)dstMap.Len);
        ref FDOp op = ref _inflight[id];
        op.Off = off;
        op.Done = 0;
        op.Total = dstMap.Len;
        op.SetRanges(Stateio.LocalClientMapping(dstMap));
    }

    /// <inheritdoc/>
    public void AddReadv(int id, long off, ulong total, object? dstFile, FileRange[]? dstFRs, Iovec[] dstMaps)
    {
        ref FDOp op = ref _inflight[id];
        op.Off = off;
        op.Done = 0;
        op.Total = total;
        op.SetRanges(Stateio.LocalClientMappings(dstMaps));
        AioFuncs.Readv(_q, (ulong)id, _fd, off, op.IovecsAddress, dstMaps.Length);
    }

    /// <inheritdoc/>
    public Errno Wait(List<Completion> cs, int minCompletions)
    {
        while (true)
        {
            int numCompletions = 0;
            _cs.Clear();
            Errno err = _q.Wait(_cs, minCompletions);
            foreach (AioCompletion aioC in _cs)
            {
                int id = (int)aioC.ID;
                ref FDOp op = ref _inflight[id];
                if (aioC.Result < 0)
                {
                    cs.Add(new Completion(id, op.Done, aioC.Err()));
                    op.Unpin();
                    numCompletions++;
                }
                else if (aioC.Result == 0)
                {
                    cs.Add(new Completion(id, op.Done, GoErr.EOF));
                    op.Unpin();
                    numCompletions++;
                }
                else
                {
                    ulong n = (ulong)aioC.Result;
                    ulong done = op.Done + n;
                    if (done == op.Total)
                    {
                        cs.Add(new Completion(id, done, Errno.NOERRNO));
                        op.Unpin();
                        numCompletions++;
                    }
                    else
                    {
                        // Continue the read until it is full or fails.
                        op.Off += (long)n;
                        op.Done = done;
                        op.SetRanges(op.Ranges.DropFirst(n));
                        if (op.Ranges.HasMapping)
                        {
                            AioFuncs.Read(_q, aioC.ID, _fd, op.Off, op.Ranges.Mapping.Base, (long)op.Ranges.Mapping.Len);
                        }
                        else
                        {
                            AioFuncs.Readv(_q, aioC.ID, _fd, op.Off, op.IovecsAddress, op.Ranges.NumMappings());
                        }
                        // A GoQueue may run the read at once, so Wait again only
                        // if there are not enough completions.
                    }
                }
            }
            if (numCompletions < minCompletions)
            {
                minCompletions -= numCompletions;
                continue;
            }
            return err;
        }
    }
}
