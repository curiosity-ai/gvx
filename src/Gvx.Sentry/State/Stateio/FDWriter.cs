// Port of pkg/sentry/state/stateio/fdwriter.go.

using Gvx.Abi;
using Gvx.Aio;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Memmap;
using AioFuncs = Gvx.Aio.Aio;
using AioCompletion = Gvx.Aio.Completion;
using HostErrno = Gvx.Host.HostErrno;

namespace Gvx.Sentry.State.Stateio;

/// <summary>
/// An <see cref="IAsyncWriter"/> for a host file descriptor (Go: FDWriter).
/// It needs no source registration.
/// </summary>
public sealed class FDWriter : IAsyncWriter
{
    private int _fd;
    private readonly uint _maxWriteBytes;
    private readonly uint _maxRanges;

    // Whether the file is extended explicitly before writes.
    private bool _preextend;
    private readonly IQueue _q;
    private readonly FDOp[] _inflight;
    private readonly List<AioCompletion> _cs;

    // The offset of the next write submission.
    private long _off;

    // The file size once inflight writes complete, excluding enqueued writes.
    private long _fileSize;

    // The last Reserve value that has not extended the file yet.
    private long _reserved;

    /// <summary>
    /// Returns an FDWriter that writes to fd and takes ownership of it (Go:
    /// NewFDWriter). fd must have file offset 0. Throws if a limit is not
    /// positive, as Go panics.
    /// </summary>
    public FDWriter(int fd, ulong maxWriteBytes, int maxRanges, int maxParallel)
    {
        if (maxWriteBytes <= 0)
        {
            throw new ArgumentException("invalid maxWriteBytes");
        }
        if (maxRanges <= 0)
        {
            throw new ArgumentException("invalid maxRanges");
        }
        if (maxParallel <= 0)
        {
            throw new ArgumentException("invalid maxParallel");
        }

        bool direct = false;
        int statusFlags = Posix.Fcntl(fd, Linux.F_GETFL, 0);
        if (statusFlags < 0)
        {
            Errno err = HostErrno.FromResult(statusFlags);
            Log.Warningf($"PERF: stateio.FDWriter: failed to get file status flags for FD {fd}: {err.Message()}; falling back to serial aio.GoQueue");
        }
        else
        {
            direct = (statusFlags & Linux.O_DIRECT) != 0;
        }

        IQueue? q = null;
        if (direct)
        {
            // Linux AIO writes on O_DIRECT files can often run in parallel.
            Errno err = AioFuncs.NewLinuxQueue(maxParallel, out q);
            if (err == Errno.NOERRNO)
            {
                // Size-extending O_DIRECT AIO writes are synchronous on many
                // filesystems, so extend the file ahead of the writes.
                _preextend = true;
            }
            else
            {
                Log.Warningf($"PERF: stateio.FDWriter: failed to create aio.LinuxQueue with capacity {maxParallel}: {err.Message()}; falling back to serial aio.GoQueue");
                q = null;
            }
        }
        // Most filesystems serialize writes to one file, so parallel writes
        // through a GoQueue would not help.
        _q = q ?? GoQueue.NewSerial(maxParallel);
        _fd = fd;
        _maxWriteBytes = (uint)Math.Min(maxWriteBytes, (ulong)Linux.MAX_RW_COUNT);
        _maxRanges = (uint)Math.Min(maxRanges, Hostfd.Hostfd.MaxReadWriteIov);
        _inflight = new FDOp[maxParallel];
        _cs = new List<AioCompletion>(maxParallel);
    }

    /// <inheritdoc/>
    public Errno Close()
    {
        int fd = Interlocked.Exchange(ref _fd, -1);
        if (fd == -1)
        {
            return Errno.NOERRNO;
        }
        _q.Destroy();
        for (int i = 0; i < _inflight.Length; i++)
        {
            _inflight[i].Unpin();
        }
        return HostErrno.FromResult(Posix.Close(fd));
    }

    /// <inheritdoc/>
    public ulong MaxWriteBytes() => _maxWriteBytes;

    /// <inheritdoc/>
    public int MaxRanges() => (int)_maxRanges;

    /// <inheritdoc/>
    public int MaxParallel() => _inflight.Length;

    /// <inheritdoc/>
    public bool NeedRegisterSourceFD() => false;

    /// <inheritdoc/>
    public Errno RegisterSourceFD(int fd, ulong size, ClientFileRangeSetting[]? settings, out object? sf) =>
        NoRegisterClientFD.Register(out sf);

    /// <inheritdoc/>
    public void AddWrite(int id, object? srcFile, FileRange srcFR, Iovec srcMap)
    {
        AioFuncs.Write(_q, (ulong)id, Volatile.Read(ref _fd), _off, srcMap.Base, (long)srcMap.Len);
        ref FDOp op = ref _inflight[id];
        op.Off = _off;
        op.Done = 0;
        op.Total = srcMap.Len;
        op.SetRanges(Stateio.LocalClientMapping(srcMap));
        _off += (long)srcMap.Len;
    }

    /// <inheritdoc/>
    public void AddWritev(int id, ulong total, object? srcFile, FileRange[]? srcFRs, Iovec[] srcMaps)
    {
        ref FDOp op = ref _inflight[id];
        op.Off = _off;
        op.Done = 0;
        op.Total = total;
        op.SetRanges(Stateio.LocalClientMappings(srcMaps));
        AioFuncs.Writev(_q, (ulong)id, Volatile.Read(ref _fd), _off, op.IovecsAddress, srcMaps.Length);
        _off += (long)total;
    }

    /// <inheritdoc/>
    public Errno Wait(List<Completion> cs, int minCompletions)
    {
        // With pre-extension, extend the file before enqueued writes do.
        if (_preextend && _fileSize < _off)
        {
            long newSize = Math.Max(_off, _reserved);
            _reserved = 0;
            int r = Posix.Ftruncate(Volatile.Read(ref _fd), newSize);
            if (r < 0)
            {
                // A FUSE server may not support extension, for example.
                Log.Infof($"PERF: stateio.FDWriter: ftruncate({Volatile.Read(ref _fd)}, {newSize}) failed: {HostErrno.FromResult(r).Message()}; disabling file pre-extension");
                _preextend = false;
                _fileSize = _off;
            }
            else
            {
                _fileSize = newSize;
            }
        }
        else
        {
            // _fileSize can exceed _off after an earlier ftruncate.
            _fileSize = Math.Max(_fileSize, _off);
        }

        while (true)
        {
            int numCompletions = 0;
            _cs.Clear();
            Errno err = _q.Wait(_cs, minCompletions);
            bool enqueuedAny = false;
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
                    cs.Add(new Completion(id, op.Done, GoErr.ShortWrite));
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
                        // Continue the write until it is full or fails.
                        op.Off += (long)n;
                        op.Done = done;
                        op.SetRanges(op.Ranges.DropFirst(n));
                        if (op.Ranges.HasMapping)
                        {
                            AioFuncs.Write(_q, aioC.ID, Volatile.Read(ref _fd), op.Off, op.Ranges.Mapping.Base, (long)op.Ranges.Mapping.Len);
                        }
                        else
                        {
                            AioFuncs.Writev(_q, aioC.ID, Volatile.Read(ref _fd), op.Off, op.IovecsAddress, op.Ranges.NumMappings());
                        }
                        // A LinuxQueue submits only inside Wait.
                        enqueuedAny = true;
                    }
                }
            }
            if (enqueuedAny)
            {
                minCompletions = Math.Max(minCompletions - numCompletions, 0);
                continue;
            }
            return err;
        }
    }

    /// <inheritdoc/>
    public void Reserve(ulong n) => _reserved = (long)n;

    /// <inheritdoc/>
    public Errno Finalize() => Errno.NOERRNO;
}
