// Port of runsc/checkpointgofer/gcs/writer.go.

using System.Collections.Concurrent;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.State.Stateio;

namespace Gvx.Runsc.Checkpointgofer.Gcs;

/// <summary>An <see cref="IAsyncWriter"/> for a GCS object (Go: gcs.Writer).</summary>
public sealed class Writer : IAsyncWriter
{
    private readonly record struct WriteSubmission(int ID, LocalClientRanges Src);

    private readonly ulong _maxWriteBytes;
    private readonly int _maxRanges;
    private readonly int _maxParallel;
    private readonly ObjectHandle _obj;
    private StorageWriter? _writer;
    private readonly BlockingCollection<WriteSubmission> _subs;
    private readonly BlockingCollection<Completion> _cmps;
    private readonly CancellationTokenSource _cancel;
    private readonly Thread _worker;

    /// <summary>Returns a Writer that writes obj (Go: NewWriter).</summary>
    public Writer(CancellationToken ctx, ObjectHandle obj, ulong maxWriteBytes, int maxRanges, int maxParallel)
    {
        _cancel = CancellationTokenSource.CreateLinkedTokenSource(ctx);
        _maxWriteBytes = maxWriteBytes;
        _maxRanges = maxRanges;
        _maxParallel = maxParallel;
        _obj = obj;
        _writer = obj.NewWriter(_cancel.Token);
        _subs = new BlockingCollection<WriteSubmission>(maxParallel);
        _cmps = new BlockingCollection<Completion>(maxParallel);
        _writer.ChunkSize = (int)_maxWriteBytes;
        // Set Content-Type explicitly to avoid wasting time on Content-Type
        // autodetection.
        _writer.ContentType = Gcs.ContentType;
        _worker = new Thread(WorkerMain) { IsBackground = true, Name = "gcs.Writer" };
        _worker.Start();
    }

    /// <inheritdoc/>
    public Errno Close()
    {
        _cancel.Cancel();
        _worker.Join();
        if (_writer is not null)
        {
            // Finalize was never called, so the error is ultimately irrelevant;
            // stateipc sends only its text.
            return _writer.Close() is { } e ? GcsErrors.ToErrno(e) : Errno.NOERRNO;
        }
        // The error of the upload was already returned by Finalize.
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
        _subs.Add(new WriteSubmission(id, Stateio.LocalClientMapping(srcMap)));

    /// <inheritdoc/>
    public void AddWritev(int id, ulong total, object? srcFile, FileRange[]? srcFRs, Iovec[] srcMaps) =>
        _subs.Add(new WriteSubmission(id, Stateio.LocalClientMappings(srcMaps)));

    /// <inheritdoc/>
    public Errno Wait(List<Completion> cs, int minCompletions) => Stateio.CompletionChanWait(_cmps, cs, minCompletions);

    /// <inheritdoc/>
    public void Reserve(ulong n)
    {
        // no-op
    }

    /// <inheritdoc/>
    public Errno Finalize()
    {
        StorageWriter sw = _writer!;
        _writer = null;
        if (sw.Close() is { } err)
        {
            return GcsErrors.MapGCSError(err, "Writer.Finalize", _obj.BucketName(), _obj.ObjectName());
        }
        return Errno.NOERRNO;
    }

    private void WorkerMain()
    {
        CancellationToken ct = _cancel.Token;
        try
        {
            while (true)
            {
                WriteSubmission sub = _subs.Take(ct);
                ulong done = 0;
                Exception? doneErr = null;
                int count = sub.Src.NumMappings();
                for (int i = 0; i < count; i++)
                {
                    int n = _writer!.Write(Stateio.SliceFromIovec(sub.Src.MappingAt(i)), out Exception? err);
                    done += (ulong)n;
                    if (err is not null)
                    {
                        doneErr = err;
                        break;
                    }
                }
                Errno e = doneErr is null ? Errno.NOERRNO : GcsErrors.MapGCSError(doneErr, "Writer.Write", _obj.BucketName(), _obj.ObjectName());
                _cmps.Add(new Completion(sub.ID, done, e), ct);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }
}
