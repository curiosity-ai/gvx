// Port of pkg/sentry/state/stateio/ioreader.go and iowriter.go.
//
// Go runs the workers as goroutines that select on a submission channel and
// a shutdown channel. The port uses threads and BlockingCollection, with a
// cancellation token for shutdown.

using System.Collections.Concurrent;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Io;
using Gvx.Secio;
using Gvx.Sentry.Memmap;

namespace Gvx.Sentry.State.Stateio;

internal readonly record struct IOSubmission(int ID, long Off, LocalClientRanges Ranges);

/// <summary>
/// An <see cref="IAsyncReader"/> that reads from an <see cref="IReaderAt"/>
/// on a pool of worker threads, mostly for tests (Go: IOReader).
/// </summary>
public sealed class IOReader : IAsyncReader
{
    private readonly IReaderAt _src;
    private readonly ulong _maxReadBytes;
    private readonly int _maxRanges;
    private readonly int _maxParallel;
    private readonly BlockingCollection<IOSubmission> _subs;
    private readonly BlockingCollection<Completion> _cmps;
    private readonly CancellationTokenSource _shutdown = new();
    private readonly Thread[] _workers;

    /// <summary>Returns an IOReader that owns src (Go: NewIOReader). Throws if a limit is not positive.</summary>
    public IOReader(IReaderAt src, ulong maxReadBytes, int maxRanges, int maxParallel)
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
        _src = src;
        _maxReadBytes = maxReadBytes;
        _maxRanges = maxRanges;
        _maxParallel = maxParallel;
        _subs = new BlockingCollection<IOSubmission>(maxParallel);
        _cmps = new BlockingCollection<Completion>(maxParallel);
        _workers = new Thread[maxParallel];
        for (int i = 0; i < maxParallel; i++)
        {
            _workers[i] = new Thread(WorkerMain) { IsBackground = true, Name = "stateio.IOReader" };
            _workers[i].Start();
        }
    }

    /// <inheritdoc/>
    public Errno Close()
    {
        _shutdown.Cancel();
        foreach (Thread t in _workers)
        {
            t.Join();
        }
        if (_src is IDisposable c)
        {
            c.Dispose();
        }
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public ulong MaxReadBytes() => _maxReadBytes;

    /// <inheritdoc/>
    public int MaxRanges() => _maxRanges;

    /// <inheritdoc/>
    public int MaxParallel() => _maxParallel;

    /// <inheritdoc/>
    public bool NeedRegisterDestinationFD() => false;

    /// <inheritdoc/>
    public Errno RegisterDestinationFD(int fd, ulong size, ClientFileRangeSetting[]? settings, out object? df) =>
        NoRegisterClientFD.Register(out df);

    /// <inheritdoc/>
    public void AddRead(int id, long off, object? dstFile, FileRange dstFR, Iovec dstMap) =>
        _subs.Add(new IOSubmission(id, off, Stateio.LocalClientMapping(dstMap)));

    /// <inheritdoc/>
    public void AddReadv(int id, long off, ulong total, object? dstFile, FileRange[]? dstFRs, Iovec[] dstMaps) =>
        _subs.Add(new IOSubmission(id, off, Stateio.LocalClientMappings(dstMaps)));

    /// <inheritdoc/>
    public Errno Wait(List<Completion> cs, int minCompletions) => Stateio.CompletionChanWait(_cmps, cs, minCompletions);

    private void WorkerMain()
    {
        try
        {
            while (true)
            {
                IOSubmission sub = _subs.Take(_shutdown.Token);
                long off = sub.Off;
                ulong done = 0;
                Errno doneErr = Errno.NOERRNO;
                int count = sub.Ranges.NumMappings();
                for (int i = 0; i < count; i++)
                {
                    Errno err = _src.ReadAt(Stateio.SliceFromIovec(sub.Ranges.MappingAt(i)), off, out int n);
                    off += n;
                    done += (ulong)n;
                    if (err != Errno.NOERRNO)
                    {
                        doneErr = err;
                        break;
                    }
                }
                _cmps.Add(new Completion(sub.ID, done, doneErr), _shutdown.Token);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }
}

/// <summary>
/// An <see cref="IAsyncWriter"/> that writes to an <see cref="IWriter"/> on
/// one worker thread, mostly for tests (Go: IOWriter).
/// </summary>
public sealed class IOWriter : IAsyncWriter
{
    private IWriter? _dst;
    private readonly ulong _maxWriteBytes;
    private readonly int _maxRanges;
    private readonly int _maxParallel;
    private readonly BlockingCollection<IOSubmission> _subs;
    private readonly BlockingCollection<Completion> _cmps;
    private readonly CancellationTokenSource _shutdown = new();
    private readonly Thread _worker;

    /// <summary>Returns an IOWriter that owns dst (Go: NewIOWriter). Throws if a limit is not positive.</summary>
    public IOWriter(IWriter dst, ulong maxWriteBytes, int maxRanges, int maxParallel)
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
        _dst = dst;
        _maxWriteBytes = maxWriteBytes;
        _maxRanges = maxRanges;
        _maxParallel = maxParallel;
        _subs = new BlockingCollection<IOSubmission>(maxParallel);
        _cmps = new BlockingCollection<Completion>(maxParallel);
        _worker = new Thread(WorkerMain) { IsBackground = true, Name = "stateio.IOWriter" };
        _worker.Start();
    }

    /// <inheritdoc/>
    public Errno Close()
    {
        _shutdown.Cancel();
        _worker.Join();
        if (_dst is IDisposable c)
        {
            c.Dispose();
        }
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public ulong MaxWriteBytes() => _maxWriteBytes;

    /// <inheritdoc/>
    public int MaxRanges() => _maxRanges;

    /// <inheritdoc/>
    public int MaxParallel() => _maxParallel;

    /// <inheritdoc/>
    public bool NeedRegisterSourceFD() => false;

    /// <inheritdoc/>
    public Errno RegisterSourceFD(int fd, ulong size, ClientFileRangeSetting[]? settings, out object? sf) =>
        NoRegisterClientFD.Register(out sf);

    /// <inheritdoc/>
    public void AddWrite(int id, object? srcFile, FileRange srcFR, Iovec srcMap) =>
        _subs.Add(new IOSubmission(id, 0, Stateio.LocalClientMapping(srcMap)));

    /// <inheritdoc/>
    public void AddWritev(int id, ulong total, object? srcFile, FileRange[]? srcFRs, Iovec[] srcMaps) =>
        _subs.Add(new IOSubmission(id, 0, Stateio.LocalClientMappings(srcMaps)));

    /// <inheritdoc/>
    public Errno Wait(List<Completion> cs, int minCompletions) => Stateio.CompletionChanWait(_cmps, cs, minCompletions);

    /// <inheritdoc/>
    public void Reserve(ulong n)
    {
    }

    /// <summary>
    /// Closes the destination if it is disposable, since arbitrary writers
    /// may flush only then; Close does not close it again.
    /// </summary>
    public Errno Finalize()
    {
        if (_dst is IDisposable c)
        {
            c.Dispose();
            _dst = null;
        }
        return Errno.NOERRNO;
    }

    private void WorkerMain()
    {
        try
        {
            while (true)
            {
                IOSubmission sub = _subs.Take(_shutdown.Token);
                ulong done = 0;
                Errno doneErr = Errno.NOERRNO;
                int count = sub.Ranges.NumMappings();
                for (int i = 0; i < count; i++)
                {
                    Errno err = _dst!.Write(Stateio.SliceFromIovec(sub.Ranges.MappingAt(i)), out int n);
                    done += (ulong)n;
                    if (err != Errno.NOERRNO)
                    {
                        doneErr = err;
                        break;
                    }
                }
                _cmps.Add(new Completion(sub.ID, done, doneErr), _shutdown.Token);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }
}
