// Port of asynchronous page loading in pkg/sentry/pgalloc/save_restore.go:
// AsyncPagesFileLoad, asyncMemoryFileLoad, aplUnloadedInfo, aplWaiter,
// aplOp, StartAsyncPagesFileLoad, Unthrottle, MemoryFilesDone, awaitLoad,
// enqueueCurOp, enqueueRange, combine, main, cancelWasteLoad, and the
// aplUnloadedSet functions (apl_unloaded_set.go).
//
// As in Go, a background thread reads the pages file while the restored
// kernel runs. Accesses to unloaded pages wait for their ranges and move
// them to the front of the queue.

using System.Diagnostics;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Ringdeque;
using Gvx.Segment;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.State.Stateio;
using SyncLock = System.Threading.Lock;
using SynceventSet = Gvx.Syncevent.Set;
using SynceventWaiter = Gvx.Syncevent.Waiter;

namespace Gvx.Sentry.Pgalloc;

/// <summary>Options of AsyncPagesFileLoad.Start (Go: AsyncPagesFileLoadOpts).</summary>
public struct AsyncPagesFileLoadOpts
{
    /// <summary>When set, reads of pages without waiters are throttled until Unthrottle.</summary>
    public bool Throttled;
}

/// <summary>Page loading state for one pages file (Go: AsyncPagesFileLoad).</summary>
public sealed class AsyncPagesFileLoad
{
    // Events of _lfStatus (Go: aplLFPending, aplLFDone).
    private const SynceventSet AplLFPending = (SynceventSet)1;
    private const SynceventSet AplLFDone = (SynceventSet)2;

    // Go: mu.
    internal readonly SyncLock Mu = new();

    // Go: errVal. Set once, by the loader thread, with Mu locked.
    private volatile IOException? _errVal;

    // Possibly unstarted ranges with at least one waiter. Protected by Mu.
    private Deque<AplFileRange> _priority;

    private int _throttled;

    // Communicates LoadFrom state to the loader thread.
    private readonly SynceventWaiter _lfStatus = new();

    // MemoryFiles that are loading from this pages file, protected by AmflsMu.
    internal readonly SyncLock AmflsMu = new();
    internal readonly List<AsyncMemoryFileLoad> Amfls = [];

    // Waiter statistics, protected by Mu.
    private int _numWaiters;
    private int _totalWaiters;
    private long _timeStartWaiters = long.MaxValue;
    private long _durWaitedOne;
    private long _durWaitedTotal;
    private ulong _bytesWaited;
    private ulong _bytesLoaded;

    // Exclusive to the loader thread, or immutable.
    private readonly Action<Exception?>? _doneCallback;
    private readonly IAsyncReader _ar;
    private readonly ulong _maxReadBytes;
    private readonly int _maxParallel;
    private readonly int _maxRanges;
    private int _qavail;
    private AplOp? _curOp;
    private uint _curOpID;
    private Gvx.Bitmap _opsBusy;
    private readonly AplOp[] _ops;

    private AsyncPagesFileLoad(IAsyncReader ar, ulong maxReadBytes, int maxParallel, Action<Exception?>? doneCallback, AsyncPagesFileLoadOpts opts)
    {
        _ar = ar;
        _maxReadBytes = maxReadBytes;
        _doneCallback = doneCallback;
        _throttled = opts.Throttled ? 1 : 0;
        _maxParallel = maxParallel;
        _qavail = maxParallel;
        _opsBusy = new Gvx.Bitmap((uint)maxParallel);
        // Mark ops in opsBusy that don't exist as permanently busy.
        for (uint i = (uint)maxParallel, n = (uint)_opsBusy.Size(); i < n; i++)
        {
            _opsBusy.Add(i);
        }
        _maxRanges = Math.Max(ar.MaxRanges(), 1);
        _ops = new AplOp[maxParallel];
        for (int i = 0; i < _ops.Length; i++)
        {
            _ops[i] = new AplOp(_maxRanges);
        }
    }

    /// <summary>
    /// Starts page loading from ar (Go: StartAsyncPagesFileLoad), which it
    /// owns even on failure. A background thread reads pages until
    /// <see cref="MemoryFilesDone"/> and every MemoryFile's pages are
    /// loaded, then reports the result to doneCallback.
    /// </summary>
    public static AsyncPagesFileLoad Start(IAsyncReader ar, Action<Exception?>? doneCallback, AsyncPagesFileLoadOpts opts = default)
    {
        ulong maxReadBytes = HostArch.PageRoundDown(ar.MaxReadBytes());
        if (maxReadBytes == 0)
        {
            ar.Close();
            throw new IOException($"stateio.AsyncReader.MaxReadBytes() ({ar.MaxReadBytes()}) must be at least one page)");
        }
        // Cap maxParallel due to the uint32 range of bitmap.Bitmap.
        int maxParallel = Math.Min(ar.MaxParallel(), 1 << 30);
        var apfl = new AsyncPagesFileLoad(ar, maxReadBytes, maxParallel, doneCallback, opts);
        new Thread(apfl.Main) { IsBackground = true, Name = "async-page-load" }.Start();
        return apfl;
    }

    /// <summary>The error that ended page loading, or null (Go: err).</summary>
    public Exception? Err() => _errVal;

    internal bool NeedRegisterDestinationFD() => _ar.NeedRegisterDestinationFD();

    internal Errno RegisterDestinationFD(int fd, ulong size, ClientFileRangeSetting[]? settings, out object? df) =>
        _ar.RegisterDestinationFD(fd, size, settings, out df);

    internal void NotifyPending() => _lfStatus.Notify(AplLFPending);

    /// <summary>Allows reads of pages without waiters at full parallelism (Go: Unthrottle). Idempotent.</summary>
    public void Unthrottle()
    {
        if (Interlocked.Exchange(ref _throttled, 0) != 0)
        {
            _lfStatus.Notify(AplLFPending);
        }
    }

    /// <summary>
    /// Must be called after LoadFrom for every MemoryFile that loads from
    /// this pages file (Go: MemoryFilesDone). Later calls have no effect.
    /// </summary>
    public void MemoryFilesDone() => _lfStatus.Notify(AplLFDone);

    private static long Nanotime() => (long)(Stopwatch.GetTimestamp() * (1e9 / Stopwatch.Frequency));

    // Go: asyncMemoryFileLoad.awaitLoad. Blocks until every page of fr is
    // loaded. Returns EIO if loading failed before it loaded them.
    // Precondition: a reference is held on every unloaded page in fr.
    internal Errno AwaitLoad(AsyncMemoryFileLoad amfl, FileRange fr)
    {
        // Lockless fast path.
        if (fr.End <= amfl.MinUnloaded)
        {
            return Errno.NOERRNO;
        }
        // fr might not be page-aligned.
        fr = new FileRange(HostArch.PageRoundDown(fr.Start), HostArch.MustPageRoundUp(fr.End));
        AplWaiter w;
        bool pending;
        lock (Mu)
        {
            if (_errVal is not null)
            {
                // A previous error means that fr is never loaded, unless it
                // already is.
                return amfl.Unloaded.IsEmptyRange(fr) ? Errno.NOERRNO : Errno.EIO;
            }
            w = AplWaiter.Get();
            w.Fr = fr;
            w.Pending = 0;
            var v = new AwaitVisitor(this, amfl, w);
            amfl.Unloaded.MutateRange(fr, ref v);
            pending = w.Pending != 0;
            if (pending)
            {
                w.TimeStart = Nanotime();
                if (_numWaiters == 0)
                {
                    _timeStartWaiters = w.TimeStart;
                }
                _numWaiters++;
                _totalWaiters++;
            }
        }
        if (pending)
        {
            w.Wakeup.WaitAndAckAll();
        }
        AplWaiter.Put(w);
        return _errVal is null ? Errno.NOERRNO : Errno.EIO;
    }

    private struct AwaitVisitor(AsyncPagesFileLoad apfl, AsyncMemoryFileLoad amfl, AplWaiter w)
        : ISegmentVisitor<ulong, AplUnloadedInfo, AplUnloadedSetFunctions>
    {
        public readonly bool Visit(SegmentSet<ulong, AplUnloadedInfo, AplUnloadedSetFunctions>.Iterator seg)
        {
            ref AplUnloadedInfo ul = ref seg.ValueRef;
            FileRange ulFR = seg.Range;
            ulong ullen = ulFR.Length();
            if (ul.Waiters is null)
            {
                apfl._bytesWaited += ullen;
                if (!ul.Started)
                {
                    apfl._priority.PushBack(new AplFileRange(amfl, ulFR));
                }
            }
            // Waiter arrays are never mutated in place, so split segments may share them.
            ul.Waiters = ul.Waiters is null ? [w] : [.. ul.Waiters, w];
            w.Pending += ullen;
            return true;
        }
    }

    // Go: cancelWasteLoad. Precondition: every page of fr is becoming waste.
    internal void CancelWasteLoad(AsyncMemoryFileLoad amfl, FileRange fr)
    {
        // Lockless fast path.
        if (fr.End <= amfl.MinUnloaded)
        {
            return;
        }
        lock (Mu)
        {
            amfl.Unloaded.RemoveRangeWith(fr, static ulseg =>
            {
                AplUnloadedInfo ul = ulseg.Value;
                if (ul.Started)
                {
                    // Page references are held while reading.
                    throw new InvalidOperationException($"pages {(FileRange)ulseg.Range} becoming waste during inflight read from async loading");
                }
                if (ul.Waiters is { Length: var n })
                {
                    throw new InvalidOperationException($"pages {(FileRange)ulseg.Range} becoming waste with {n} async load waiters");
                }
            });
        }
    }

    private bool CanEnqueue() => _qavail > 0;

    // Go: enqueueCurOp. Precondition: CanEnqueue().
    private void EnqueueCurOp()
    {
        if (_qavail <= 0)
        {
            throw new InvalidOperationException("queue full");
        }
        AplOp op = _curOp!;
        if (op.Total == 0)
        {
            throw new InvalidOperationException("invalid read of 0 bytes");
        }
        if (op.Total > _maxReadBytes)
        {
            throw new InvalidOperationException($"read of {op.Total} bytes exceeds per-read limit of {_maxReadBytes} bytes");
        }
        _qavail--;
        _curOp = null;
        if (op.NFrs == 1 && op.NIovecs == 1)
        {
            // A non-vectorized read saves an indirection in the reader.
            _ar.AddRead((int)_curOpID, op.Off(), op.Amfl!.Df, op.Frs[0], op.Iovecs[0]);
        }
        else
        {
            _ar.AddReadv((int)_curOpID, op.Off(), op.Total, op.Amfl!.Df, op.Frs.AsSpan(0, op.NFrs).ToArray(), op.Iovecs.AsSpan(0, op.NIovecs).ToArray());
        }
    }

    // Go: enqueueRange. Preconditions: CanEnqueue(); fr is non-empty and
    // page-aligned.
    private ulong EnqueueRange(AsyncMemoryFileLoad amfl, FileRange fr, ulong off, bool tempRef)
    {
        while (true)
        {
            if (_curOp is null)
            {
                if (!_opsBusy.TryFirstZero(0, out uint id))
                {
                    throw new InvalidOperationException($"all ops busy with qavail={_qavail}");
                }
                _opsBusy.Add(id);
                AplOp op = _ops[id];
                op.Total = 0;
                op.NFrs = 0;
                op.NIovecs = 0;
                _curOp = op;
                _curOpID = id;
            }
            ulong n = Combine(amfl, fr, off, tempRef);
            if (n > 0)
            {
                return n;
            }
            // Flush the existing (conflicting) op and try again with a new one.
            EnqueueCurOp();
            if (!CanEnqueue())
            {
                return 0;
            }
        }
    }

    // Go: combine. Adds as much of the load as possible to _curOp and
    // returns the bytes added. Preconditions: fr is non-empty and
    // page-aligned.
    private ulong Combine(AsyncMemoryFileLoad amfl, FileRange fr, ulong off, bool tempRef)
    {
        AplOp op = _curOp!;
        if (op.Total != 0)
        {
            if (op.End != off)
            {
                // Non-contiguous in the pages file.
                return 0;
            }
            if (op.Amfl != amfl)
            {
                // Differing MemoryFile.
                return 0;
            }
            if (op.NFrs == op.Frs.Length && op.Frs[op.NFrs - 1].End != fr.Start)
            {
                // Non-contiguous in the MemoryFile, and out of FileRanges.
                return 0;
            }
            if (op.TempRef != tempRef)
            {
                // Incompatible reference counting.
                return 0;
            }
        }

        // Apply direct length limits.
        ulong n = fr.Length();
        if (op.Total + n >= _maxReadBytes)
        {
            n = _maxReadBytes - op.Total;
        }
        if (n == 0)
        {
            return 0;
        }
        fr = new FileRange(fr.Start, fr.Start + n);

        // Collect iovecs, which may further limit length.
        n = amfl.F.CollectLoadIovecs(fr, op.Iovecs, ref op.NIovecs);
        if (n == 0)
        {
            return 0;
        }
        fr = new FileRange(fr.Start, fr.Start + n);

        // With the length decided, finish updating op.
        if (op.Total == 0)
        {
            op.End = off;
            op.Amfl = amfl;
        }
        op.End += n;
        op.Total += n;
        op.TempRef = tempRef;
        if (op.NFrs > 0 && op.Frs[op.NFrs - 1].End == fr.Start)
        {
            op.Frs[op.NFrs - 1] = new FileRange(op.Frs[op.NFrs - 1].Start, fr.End);
        }
        else
        {
            op.Frs[op.NFrs++] = fr;
        }
        return n;
    }

    // Go: main.
    private void Main()
    {
        var completions = new List<Completion>();
        var wakeups = new List<AplWaiter>();
        var decRefs = new List<AplFileRange>();
        long timeStart = 0;

        // DecRef can enter CancelWasteLoad and take Mu. Drop these
        // references only after releasing both loader locks.
        void CollectRefs(AplOp op)
        {
            if (op.TempRef)
            {
                for (int i = 0; i < op.NFrs; i++)
                {
                    decRefs.Add(new AplFileRange(op.Amfl!, op.Frs[i]));
                }
            }
        }
        void FinishCompletions()
        {
            foreach (AplWaiter w in wakeups)
            {
                w.Wakeup.Notify((SynceventSet)1);
            }
            wakeups.Clear();
            foreach (AplFileRange fr in decRefs)
            {
                fr.Amfl.F.DecRef(fr.Fr);
            }
            decRefs.Clear();
        }

        try
        {
            // Don't start timing until there are pages to load.
            _lfStatus.Wait();
            timeStart = Nanotime();
            Log.Debugf($"Async page loading started");
            MainLoop(completions, wakeups, CollectRefs, FinishCompletions, timeStart);
        }
        finally
        {
            // Close ar first since this synchronously stops inflight I/O.
            Errno cerr = _ar.Close();
            if (cerr != Errno.NOERRNO)
            {
                // Completed reads are complete irrespective of the error.
                Log.Warningf($"Async page loading: stateio.AsyncReader.Close failed: {cerr.Message()}");
            }
            // Wake any remaining waiters so that they observe the error. Leave
            // all segments in Unloaded so that new callers of AwaitLoad still
            // observe the permanently unloaded segments.
            lock (AmflsMu)
            {
                lock (Mu)
                {
                    foreach (AsyncMemoryFileLoad amfl in Amfls)
                    {
                        for (var ulseg = amfl.Unloaded.FirstSegment(); ulseg.Ok; ulseg = ulseg.NextSegment())
                        {
                            ref AplUnloadedInfo ul = ref ulseg.ValueRef;
                            ulong ullen = ((FileRange)ulseg.Range).Length();
                            foreach (AplWaiter w in ul.Waiters ?? [])
                            {
                                w.Pending -= ullen;
                                if (w.Pending == 0)
                                {
                                    w.Wakeup.Notify((SynceventSet)1);
                                }
                            }
                            ul.Started = false;
                            ul.Waiters = null;
                        }
                        if (amfl.DoneCallback is { } cb)
                        {
                            amfl.DoneCallback = null;
                            cb(_errVal);
                        }
                    }
                }
            }
            // Once Close has stopped the reads and their ranges are no longer
            // started, references held by unfinished reads can be dropped.
            if (_errVal is not null)
            {
                _opsBusy.ForEach(0, (uint)_ops.Length, id =>
                {
                    CollectRefs(_ops[id]);
                    return true;
                });
            }
            // A failed batch can also contain earlier successful reads whose
            // waiters were already removed from Unloaded.
            FinishCompletions();
            _doneCallback?.Invoke(_errVal);
        }
    }

    private void SetErr()
    {
        lock (Mu)
        {
            _errVal = new IOException(Errno.EIO.Message());
        }
    }

    private void MainLoop(List<Completion> completions, List<AplWaiter> wakeups, Action<AplOp> collectRefs, Action finishCompletions, long timeStart)
    {
        while (true)
        {
            // Enqueue as many reads as possible.
            if (!CanEnqueue())
            {
                throw new InvalidOperationException("main loop invariant failed");
            }
            // Prioritize reading pages with waiters.
            lock (Mu)
            {
                EnqueuePriorityLocked();
            }
            // Fill the remaining queue with reads of pages without waiters.
            bool throttled = Volatile.Read(ref _throttled) != 0;
            if (CanEnqueue() && (!throttled || (_qavail == _maxParallel && _curOp is null)))
            {
                lock (AmflsMu)
                {
                    EnqueueUnawaitedLocked(throttled);
                }
            }
            // Flush the pending op.
            if (_curOp is not null)
            {
                EnqueueCurOp();
            }

            if (_qavail == _maxParallel)
            {
                // Out of work to do.
                SynceventSet ev = _lfStatus.Wait();
                if ((ev & AplLFPending) != 0)
                {
                    // We may have raced with LoadFrom inserting into Unloaded.
                    _lfStatus.Ack(AplLFPending);
                    continue;
                }
                if ((ev & AplLFDone) != 0)
                {
                    // Completed all loading for all MemoryFiles.
                    long durTotal = Nanotime() - timeStart;
                    lock (Mu)
                    {
                        Log.Infof($"Async page loading completed in {D(durTotal)} ({_bytesLoaded} bytes); {_totalWaiters} waiters waited {D(_durWaitedOne)}~{D(_durWaitedTotal)} for {_bytesWaited} bytes");
                    }
                    return;
                }
                throw new InvalidOperationException($"unknown events in lfStatus: {(ulong)ev:x}");
            }

            // Wait for any number of reads to complete.
            completions.Clear();
            Errno werr = _ar.Wait(completions, 1);
            if (werr != Errno.NOERRNO)
            {
                Log.Warningf($"Async page loading failed: stateio.AsyncReader.Wait failed: {werr.Message()}");
                SetErr();
                return;
            }

            // Process completions.
            bool failed = false;
            lock (AmflsMu)
            {
                lock (Mu)
                {
                    failed = ProcessCompletionsLocked(completions, wakeups, collectRefs);
                }
            }
            if (failed)
            {
                return;
            }
            finishCompletions();
        }
    }

    private void EnqueuePriorityLocked()
    {
        while (CanEnqueue() && !_priority.Empty())
        {
            AplFileRange fr = _priority.PopFront();
            // Every page of fr has waiters and was split around fr by
            // AwaitLoad, and Unloaded never merges segments with waiters.
            var ulseg = fr.Amfl.Unloaded.LowerBoundSegment(fr.Fr.Start);
            while (ulseg.Ok && ulseg.Start < fr.Fr.End)
            {
                ref AplUnloadedInfo ul = ref ulseg.ValueRef;
                FileRange ulFR = ulseg.Range;
                if (ul.Started)
                {
                    fr = fr with { Fr = new FileRange(ulFR.End, fr.Fr.End) };
                    ulseg = ulseg.NextSegment();
                    continue;
                }
                // Awaited pages hold a reference (AwaitLoad's precondition),
                // so they cannot become waste.
                ulong n = EnqueueRange(fr.Amfl, ulFR, ul.Off, false);
                if (n == 0)
                {
                    // Try again when the queue has space.
                    _priority.PushFront(fr);
                    break;
                }
                ulFR = new FileRange(ulFR.Start, ulFR.Start + n);
                ulseg = fr.Amfl.Unloaded.SplitAfter(ulseg, ulFR.End);
                ulseg.ValueRef.Started = true;
                fr = fr with { Fr = new FileRange(ulFR.End, fr.Fr.End) };
                if (fr.Fr.Length() > 0)
                {
                    // Cycle the rest of fr to the end, so large awaited reads
                    // do not starve other waiters.
                    _priority.PushBack(fr);
                    break;
                }
                ulseg = ulseg.NextSegment();
            }
        }
    }

    private void EnqueueUnawaitedLocked(bool throttled)
    {
        // Unawaited loads from earlier MemoryFiles go first: the kernel loads
        // the MemoryFile holding application memory before the others.
        foreach (AsyncMemoryFileLoad amfl in Amfls)
        {
            amfl.F.LockForLoad();
            try
            {
                lock (Mu)
                {
                    var ulseg = amfl.Unloaded.LowerBoundSegment(amfl.MinUnstarted);
                    while (ulseg.Ok)
                    {
                        ref AplUnloadedInfo ul = ref ulseg.ValueRef;
                        FileRange ulFR = ulseg.Range;
                        if (ul.Started)
                        {
                            amfl.MinUnstarted = ulFR.End;
                            ulseg = ulseg.NextSegment();
                            continue;
                        }
                        // Page references taken while reading keep the pages
                        // from becoming waste.
                        ulong n = throttled && _curOp is not null
                            ? Combine(amfl, ulFR, ul.Off, true) // Only extend the single throttled read.
                            : EnqueueRange(amfl, ulFR, ul.Off, true);
                        if (n == 0)
                        {
                            return;
                        }
                        bool partial = n < ulFR.Length();
                        ulFR = new FileRange(ulFR.Start, ulFR.Start + n);
                        ulseg = amfl.Unloaded.SplitAfter(ulseg, ulFR.End);
                        ulseg.ValueRef.Started = true;
                        amfl.MinUnstarted = ulFR.End;
                        amfl.F.IncRefLockedForLoad(ulFR);
                        if ((throttled && partial) || !CanEnqueue())
                        {
                            return;
                        }
                        ulseg = ulseg.NextSegment();
                    }
                }
            }
            finally
            {
                amfl.F.UnlockForLoad();
            }
        }
    }

    // Returns true if loading failed.
    private bool ProcessCompletionsLocked(List<Completion> completions, List<AplWaiter> wakeups, Action<AplOp> collectRefs)
    {
        foreach (Completion c in completions)
        {
            AplOp op = _ops[c.ID];
            _opsBusy.Remove((uint)c.ID);
            _qavail++;
            collectRefs(op);
            if (c.N != op.Total)
            {
                Log.Warningf($"Async page loading failed: read for MemoryFile pages {FormatFrs(op)} (total {op.Total} bytes) returned {c.N} bytes, error: {(c.Err == Errno.NOERRNO ? "<nil>" : c.Err.Message())}");
                _errVal = new IOException(Errno.EIO.Message());
                return true;
            }
            _bytesLoaded += op.Total;
            AsyncMemoryFileLoad amfl = op.Amfl!;
            long now = 0;
            for (int i = 0; i < op.NFrs; i++)
            {
                FileRange fr = op.Frs[i];
                // Every page of fr was started and split around fr when it
                // was started, and Unloaded never merges started segments.
                for (var ulseg = amfl.Unloaded.FindSegment(fr.Start); ulseg.Ok && ulseg.Start < fr.End; ulseg = amfl.Unloaded.Remove(ulseg).NextSegment())
                {
                    AplUnloadedInfo ul = ulseg.Value;
                    ulong ullen = ((FileRange)ulseg.Range).Length();
                    if (!ul.Started)
                    {
                        throw new InvalidOperationException($"MemoryFile: completion of {fr} includes pages {(FileRange)ulseg.Range} that were never started");
                    }
                    foreach (AplWaiter w in ul.Waiters ?? [])
                    {
                        w.Pending -= ullen;
                        if (w.Pending == 0)
                        {
                            wakeups.Add(w);
                            if (now == 0)
                            {
                                now = Nanotime();
                            }
                            _durWaitedTotal += now - w.TimeStart;
                            _numWaiters--;
                            if (_numWaiters == 0)
                            {
                                _durWaitedOne += now - _timeStartWaiters;
                                _timeStartWaiters = long.MaxValue;
                            }
                        }
                    }
                }
            }
            // Keep MinUnloaded up to date; it is exact only once LoadFrom
            // finished inserting into Unloaded.
            if (amfl.LfDone)
            {
                if (amfl.Unloaded.IsEmpty())
                {
                    FinishLocked(amfl);
                }
                else
                {
                    amfl.MinUnloaded = amfl.Unloaded.FirstSegment().Start;
                }
            }
        }
        return false;
    }

    // Ends loading for amfl, whose pages are all loaded. Preconditions:
    // AmflsMu and Mu are locked.
    internal void FinishLocked(AsyncMemoryFileLoad amfl)
    {
        amfl.MinUnloaded = ulong.MaxValue;
        Amfls.Remove(amfl);
        amfl.F.ClearAsyncPageLoad();
        if (amfl.DoneCallback is { } cb)
        {
            amfl.DoneCallback = null;
            cb(null);
        }
    }

    private static string D(long ns) => new Gvx.Time.Duration(ns).ToString();

    private static string FormatFrs(AplOp op) => "[" + string.Join(" ", op.Frs.AsSpan(0, op.NFrs).ToArray().Select(f => f.ToString())) + "]";
}

/// <summary>Page loading state for one MemoryFile (Go: asyncMemoryFileLoad).</summary>
internal sealed class AsyncMemoryFileLoad(MemoryFile f, AsyncPagesFileLoad pf, object? df, Action<Exception?>? doneCallback)
{
    public readonly MemoryFile F = f;
    public readonly AsyncPagesFileLoad Pf = pf;
    public readonly object? Df = df;

    // Protected by Pf.Mu.
    public Action<Exception?>? DoneCallback = doneCallback;

    private ulong _minUnloaded;

    /// <summary>The offset of the first unloaded byte.</summary>
    public ulong MinUnloaded
    {
        get => Volatile.Read(ref _minUnloaded);
        set => Volatile.Write(ref _minUnloaded, value);
    }

    /// <summary>Unloaded pages; protected by Pf.Mu.</summary>
    public readonly SegmentSet<ulong, AplUnloadedInfo, AplUnloadedSetFunctions> Unloaded = new();

    /// <summary>Whether LoadFrom finished inserting into Unloaded; protected by Pf.Mu.</summary>
    public bool LfDone;

    /// <summary>The lowest offset that may map to an unstarted segment; loader thread only.</summary>
    public ulong MinUnstarted;

    public Errno AwaitLoad(FileRange fr) => Pf.AwaitLoad(this, fr);
}

/// <summary>The value of the unloaded set (Go: aplUnloadedInfo).</summary>
internal struct AplUnloadedInfo
{
    /// <summary>The pages file offset of the first page.</summary>
    public ulong Off;

    /// <summary>Whether a read was enqueued for these pages.</summary>
    public bool Started;

    /// <summary>Waiters for these pages. Never mutated in place.</summary>
    public AplWaiter[]? Waiters;
}

/// <summary>Set parameters of aplUnloadedSet (minDegree 3, no gap tracking).</summary>
internal readonly struct AplUnloadedSetFunctions : ISetFunctions<ulong, AplUnloadedInfo>
{
    public static ulong MinKey => 0;

    public static ulong MaxKey => ulong.MaxValue;

    public static void ClearValue(ref AplUnloadedInfo value) => value.Waiters = null;

    public static bool Merge(Range<ulong> r1, AplUnloadedInfo v1, Range<ulong> r2, AplUnloadedInfo v2, out AplUnloadedInfo merged)
    {
        merged = default;
        if (v1.Off + r1.Length() != v2.Off)
        {
            return false;
        }
        if (v1.Started || v2.Started || v1.Waiters is not null || v2.Waiters is not null)
        {
            // These segments are removed separately as reads complete.
            return false;
        }
        merged = v1;
        return true;
    }

    public static void Split(Range<ulong> r, AplUnloadedInfo v, ulong split, out AplUnloadedInfo v1, out AplUnloadedInfo v2)
    {
        v1 = v;
        v2 = new AplUnloadedInfo { Off = v.Off + (split - r.Start), Started = v.Started, Waiters = v.Waiters };
    }

    public static string FormatRange(Range<ulong> r) => ((FileRange)r).ToString();
}

/// <summary>A thread waiting for pages (Go: aplWaiter).</summary>
internal sealed class AplWaiter
{
    [ThreadStatic]
    private static AplWaiter? t_cached;

    public readonly SynceventWaiter Wakeup = new();
    public FileRange Fr;
    public long TimeStart;

    // Unloaded bytes this waiter waits for; protected by the pages file's Mu.
    public ulong Pending;

    public static AplWaiter Get()
    {
        AplWaiter? w = t_cached;
        if (w is null)
        {
            return new AplWaiter();
        }
        t_cached = null;
        return w;
    }

    public static void Put(AplWaiter w) => t_cached = w;
}

/// <summary>A MemoryFile range of one MemoryFile load (Go: aplFileRange).</summary>
internal readonly record struct AplFileRange(AsyncMemoryFileLoad Amfl, FileRange Fr);

/// <summary>The state of one read (Go: aplOp).</summary>
internal sealed class AplOp(int maxRanges)
{
    public ulong Total;
    public ulong End;
    public AsyncMemoryFileLoad? Amfl;
    public readonly FileRange[] Frs = new FileRange[maxRanges];
    public int NFrs;
    public readonly Iovec[] Iovecs = new Iovec[maxRanges];
    public int NIovecs;
    public bool TempRef;

    public long Off() => (long)(End - Total);
}
