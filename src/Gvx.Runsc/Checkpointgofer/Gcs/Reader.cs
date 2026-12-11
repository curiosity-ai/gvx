// Port of runsc/checkpointgofer/gcs/reader.go.
//
// Go runs maxParallel worker goroutines that select on a submission channel
// and the context. The port runs threads that take from a bounded
// BlockingCollection until the cancellation token fires.

using System.Collections.Concurrent;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.State.Stateio;

namespace Gvx.Runsc.Checkpointgofer.Gcs;

/// <summary>An <see cref="IAsyncReader"/> for a GCS object (Go: gcs.Reader).</summary>
public sealed class Reader : IAsyncReader
{
    private readonly record struct ReadSubmission(int ID, long Off, ulong Total, LocalClientRanges Dst);

    private readonly ulong _maxReadBytes;
    private readonly int _maxRanges;
    private readonly int _maxParallel;
    private readonly ObjectHandle _obj;
    private readonly BlockingCollection<ReadSubmission> _subs;
    private readonly BlockingCollection<Completion> _cmps;
    private readonly CancellationTokenSource _cancel;
    private readonly Thread[] _workers;

    /// <summary>Returns a Reader of obj (Go: NewReader).</summary>
    public Reader(CancellationToken ctx, ObjectHandle obj, ulong maxReadBytes, int maxRanges, int maxParallel)
    {
        _cancel = CancellationTokenSource.CreateLinkedTokenSource(ctx);
        _maxReadBytes = maxReadBytes;
        _maxRanges = maxRanges;
        _maxParallel = maxParallel;
        _obj = obj;
        _subs = new BlockingCollection<ReadSubmission>(maxParallel);
        _cmps = new BlockingCollection<Completion>(maxParallel);
        _workers = new Thread[maxParallel];
        for (int i = 0; i < maxParallel; i++)
        {
            _workers[i] = new Thread(WorkerMain) { IsBackground = true, Name = "gcs.Reader" };
            _workers[i].Start();
        }
    }

    /// <inheritdoc/>
    public Errno Close()
    {
        _cancel.Cancel();
        foreach (Thread t in _workers)
        {
            t.Join();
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
        _subs.Add(new ReadSubmission(id, off, dstMap.Len, Stateio.LocalClientMapping(dstMap)));

    /// <inheritdoc/>
    public void AddReadv(int id, long off, ulong total, object? dstFile, FileRange[]? dstFRs, Iovec[] dstMaps) =>
        _subs.Add(new ReadSubmission(id, off, total, Stateio.LocalClientMappings(dstMaps)));

    /// <inheritdoc/>
    public Errno Wait(List<Completion> cs, int minCompletions) => Stateio.CompletionChanWait(_cmps, cs, minCompletions);

    private void WorkerMain()
    {
        CancellationToken ct = _cancel.Token;
        ObjectHandle obj = _obj;
        try
        {
            while (true)
            {
                ReadSubmission sub = _subs.Take(ct);
                RangeReader rr;
                try
                {
                    rr = obj.NewRangeReader(sub.Off, (long)sub.Total, ct);
                }
                catch (Exception e) when (e is not ObjectDisposedException)
                {
                    Errno err = GcsErrors.HttpCodeFromError(e, out int code) && code == GcsErrors.StatusRangeNotSatisfiable
                        ? GoErr.EOF
                        : GcsErrors.MapGCSError(e, "Reader.NewRangeReader", obj.BucketName(), obj.ObjectName());
                    _cmps.Add(new Completion(sub.ID, 0, err), ct);
                    continue;
                }
                ulong done = 0;
                Errno doneErr = Errno.NOERRNO;
                using (rr)
                {
                    int count = sub.Dst.NumMappings();
                    for (int i = 0; i < count; i++)
                    {
                        Span<byte> dst = Stateio.SliceFromIovec(sub.Dst.MappingAt(i));
                        int n;
                        try
                        {
                            n = rr.ReadFull(dst);
                        }
                        catch (Exception e) when (e is not OperationCanceledException || e is ContextCanceledException)
                        {
                            doneErr = GcsErrors.ToErrno(e);
                            break;
                        }
                        done += (ulong)n;
                        if (n < dst.Length)
                        {
                            // io.ReadFull's EOF and ErrUnexpectedEOF both become EOF.
                            doneErr = GoErr.EOF;
                            break;
                        }
                    }
                }
                _cmps.Add(new Completion(sub.ID, done, doneErr), ct);
                // Go reuses the read handle of the response; HTTP reads have none.
            }
        }
        catch (OperationCanceledException)
        {
        }
    }
}
