// Port of runsc/checkpointgofer/gcs/parallelwriter.go: recursive parallel
// composite upload. See the Go file for the design of the composition graph.
//
// Go runs writer and deleter goroutines that select on channels and a
// context, and starts a goroutine per composition. The port uses threads,
// bounded BlockingCollections, and cancellation tokens; composer threads
// are counted by a Gate, as in Go.

using System.Collections.Concurrent;
using System.Text;
using Gvx.Errors;
using Gvx.GvxControl;
using Gvx.Interop;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.State.Stateio;
using Gate = Gvx.Sync.Gate;

namespace Gvx.Runsc.Checkpointgofer.Gcs;

/// <summary>An <see cref="IAsyncWriter"/> using parallel composite upload (Go: gcs.ParallelWriter).</summary>
public sealed class ParallelWriter : IAsyncWriter
{
    /// <summary>The most inputs of one compose operation.</summary>
    internal const int ComposeMax = 32;

    /// <summary>An object created during parallel composite upload (Go: composeNode).</summary>
    private abstract class ComposeNode(ObjectHandle obj)
    {
        /// <summary>The object; immutable once Ready.</summary>
        public ObjectHandle Obj = obj;

        public readonly Lock ReadyMu = new();

        /// <summary>The branch Obj will be composed into. Guarded by ReadyMu.</summary>
        public ComposeBranch? Parent;

        /// <summary>Whether Obj has been created. Guarded by ReadyMu.</summary>
        public bool Ready;
    }

    /// <summary>An object created by writing it (Go: composeLeaf).</summary>
    private sealed class ComposeLeaf(ObjectHandle obj, int id, LocalClientRanges src) : ComposeNode(obj)
    {
        public readonly int ID = id;
        public readonly LocalClientRanges Src = src;
    }

    /// <summary>An object created by composing others (Go: composeBranch).</summary>
    private sealed class ComposeBranch(ObjectHandle obj) : ComposeNode(obj)
    {
        public bool Mixed;
        public uint PartsMax;
        public int PartsReadyValue;
        public uint PartsLen;
        public readonly ComposeNode?[] Parts = new ComposeNode?[ComposeMax];

        public uint PartsReadyAdd(uint d) => (uint)Interlocked.Add(ref PartsReadyValue, (int)d);

        public uint PartsReady => (uint)Volatile.Read(ref PartsReadyValue);

        // Preconditions: ReadyMu is locked.
        public bool IsRecursivelyFull()
        {
            ComposeBranch b = this;
            while (true)
            {
                if (b.PartsLen != ComposeMax)
                {
                    return false;
                }
                switch (b.Parts[ComposeMax - 1])
                {
                    case ComposeLeaf:
                        return true;
                    case ComposeBranch last:
                        b = last;
                        break;
                    default:
                        throw new InvalidOperationException($"unknown composeNode.impl {b.Parts[ComposeMax - 1]?.GetType()}");
                }
            }
        }
    }

    private struct ComposeLevel
    {
        public ComposeNode? FirstPart;
        public ComposeBranch? Parent;
        public ulong PrevParents;
    }

    private readonly ulong _maxWriteBytes;
    private readonly int _maxRanges;
    private readonly int _maxParallel;
    private readonly BucketHandle _bucket;
    private readonly ObjectHandle _obj;
    private readonly BlockingCollection<ComposeLeaf> _subs;
    private readonly BlockingCollection<Completion> _cmps;
    private readonly CancellationTokenSource _writerCtx;
    private readonly CancellationTokenSource _deleterCtx;
    private string _tmpPrefix = "";
    private int _tmpFmtPrefixLen;
    private ulong _prevLeaves;
    private List<ComposeLevel>? _levels = [];
    private readonly WaitGroup _workers = new();
    private Gate _composes;
    private Exception? _composeErr;
    private readonly WaitGroup _deletes = new();
    private readonly BlockingCollection<ObjectHandle> _delete;

    /// <summary>Returns a ParallelWriter that constructs obj (Go: NewParallelWriter).</summary>
    public ParallelWriter(CancellationToken ctx, BucketHandle bkt, ObjectHandle obj, ulong maxWriteBytes, int maxRanges, int maxParallel)
    {
        _writerCtx = CancellationTokenSource.CreateLinkedTokenSource(ctx);
        _deleterCtx = CancellationTokenSource.CreateLinkedTokenSource(ctx);
        _maxWriteBytes = maxWriteBytes;
        _maxRanges = maxRanges;
        _maxParallel = maxParallel;
        _bucket = bkt;
        _obj = obj;
        _subs = new BlockingCollection<ComposeLeaf>(maxParallel);
        _cmps = new BlockingCollection<Completion>(maxParallel);
        _delete = new BlockingCollection<ObjectHandle>(maxParallel * 2 /* arbitrary */);
        InitTmpFmt();
        _workers.Add(maxParallel);
        for (int i = 0; i < maxParallel; i++)
        {
            new Thread(WriterMain) { IsBackground = true, Name = "gcs.ParallelWriter" }.Start();
        }
        const int numDeleters = 32 /* arbitrary */;
        _workers.Add(numDeleters);
        for (int i = 0; i < numDeleters; i++)
        {
            new Thread(DeleterMain) { IsBackground = true, Name = "gcs.ParallelWriter.delete" }.Start();
        }
    }

    private void InitTmpFmt()
    {
        // Temporary object names start with the name of the object being
        // created, because permissions usually follow name prefixes.
        _tmpPrefix = _obj.ObjectName() + "_";
        _tmpFmtPrefixLen = Encoding.UTF8.GetByteCount($"{_tmpPrefix}{0:x16}_part_");
    }

    // Go: fmt.Sprintf(tmpFmt, rand.Uint64(), levelIndex, partIndex).
    private string MakePartName(int levelIndex, ulong partIndex) =>
        $"{_tmpPrefix}{(ulong)Random.Shared.NextInt64() ^ ((ulong)Random.Shared.Next() << 63):x16}_part_{levelIndex}_{partIndex:x8}";

    /// <inheritdoc/>
    public Errno Close()
    {
        _writerCtx.Cancel();
        // Wait for composes to finish since this affects which objects exist.
        _composes.Close();
        // Delete temporary objects.
        if (_levels is not null)
        {
            foreach (ComposeLevel level in _levels)
            {
                if (level.FirstPart is not null)
                {
                    GoDeleteRecursive(level.FirstPart);
                }
            }
        }
        _deletes.Wait();
        _deleterCtx.Cancel();
        _workers.Wait();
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
    public void AddWrite(int id, object? srcFile, FileRange srcFR, Iovec srcMap)
    {
        ComposeLeaf leaf = MakeLeaf(id, Stateio.LocalClientMapping(srcMap));
        InsertIntoWriteCompositionGraph(leaf);
        _subs.Add(leaf);
    }

    /// <inheritdoc/>
    public void AddWritev(int id, ulong total, object? srcFile, FileRange[]? srcFRs, Iovec[] srcMaps)
    {
        ComposeLeaf leaf = MakeLeaf(id, Stateio.LocalClientMappings(srcMaps));
        InsertIntoWriteCompositionGraph(leaf);
        _subs.Add(leaf);
    }

    private ComposeLeaf MakeLeaf(int id, LocalClientRanges src)
    {
        var leaf = new ComposeLeaf(_bucket.Object(MakePartName(0, _prevLeaves)), id, src);
        _prevLeaves++;
        return leaf;
    }

    private void InsertIntoWriteCompositionGraph(ComposeLeaf leaf)
    {
        List<ComposeLevel> levels = _levels!;
        ComposeNode node = leaf;
        int levelIndex = 0;
        while (true)
        {
            // Invariant: node.Parent == null; node.Ready == false.
            if (levelIndex < levels.Count)
            {
                ComposeLevel level = levels[levelIndex];
                if (level.FirstPart is { } nodePrev)
                {
                    // Create a new branch at the next level composing these
                    // two nodes.
                    var parent = new ComposeBranch(_bucket.Object(MakePartName(levelIndex + 1, level.PrevParents)))
                    {
                        PartsMax = ComposeMax,
                        PartsLen = 2,
                    };
                    parent.Parts[0] = nodePrev;
                    parent.Parts[1] = node;
                    lock (nodePrev.ReadyMu)
                    {
                        nodePrev.Parent = parent;
                        if (nodePrev.Ready)
                        {
                            Volatile.Write(ref parent.PartsReadyValue, 1);
                        }
                    }
                    lock (node.ReadyMu)
                    {
                        node.Parent = parent;
                    }
                    level.FirstPart = null;
                    level.Parent = parent;
                    levels[levelIndex] = level;
                    // Since we added a new node, we need to recurse.
                    levelIndex++;
                    node = parent;
                    continue;
                }
                if (level.Parent is { } p)
                {
                    // Add this node to the existing branch at the next level.
                    p.Parts[p.PartsLen] = node;
                    p.PartsLen++;
                    if (p.PartsLen == ComposeMax)
                    {
                        // This branch is now full.
                        level.Parent = null;
                        level.PrevParents++;
                        levels[levelIndex] = level;
                    }
                    lock (node.ReadyMu)
                    {
                        node.Parent = p;
                    }
                    break;
                }
            }
            else
            {
                levels.Add(default);
            }
            // Defer creating a branch at the next level until there is a
            // second node to compose into that branch.
            ComposeLevel l = levels[levelIndex];
            l.FirstPart = node;
            levels[levelIndex] = l;
            break;
        }
    }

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
        Log.Debugf($"Finalizing {_obj.ObjectName()}");

        // Collect all remaining objects to be composed in the order that they
        // should appear in the final object, regardless of their level.
        List<ComposeNode> nodes = GetEventuallyReadyNodes();

        // Discard the previous composition graph, and transfer responsibility
        // for deleting remaining temporary objects from Close to us.
        int levelBase = _levels!.Count - 1;
        _levels = null;
        CancellationToken ctx = _writerCtx.Token;

        if (nodes.Count == 0)
        {
            // This is only possible if nothing was written.
            StorageWriter sw = _obj.NewWriter(ctx);
            sw.ChunkSize = 1;
            sw.ContentType = Gcs.ContentType;
            // Force standard storage class for consistent behavior.
            sw.StorageClass = "STANDARD";
            if (sw.Close() is { } err)
            {
                if (GcsErrors.HttpCodeFromError(err, out int code) && GcsErrors.IsPermissionDeniedCode(code))
                {
                    Log.Infof($"gcs.ParallelWriter.Finalize returning EACCES for empty write error: {err.Message}");
                    return Errno.EACCES;
                }
                return GoErr.FromMessage($"failed to write empty {_obj.ObjectName()}: {err.Message}");
            }
            Log.Debugf($"Wrote empty {_obj.ObjectName()}");
            return Errno.NOERRNO;
        }

        if (nodes.Count == 1)
        {
            // nodes[0] might be a branch; wait for it to become ready.
            _composes.Close();
            if (Volatile.Read(ref _composeErr) is { } cerr)
            {
                return ComposeFailure(cerr);
            }
            ObjectHandle src = nodes[0].Obj;
            ObjectAttrs attrs;
            try
            {
                attrs = src.Move(_obj.ObjectName(), ctx);
                Log.Debugf($"Renamed {_obj.ObjectName()} ({attrs.Size / (double)(1 << 20):F1} MiB) from {src.ObjectName()}");
                return Errno.NOERRNO;
            }
            catch (Exception e) when (e is not ObjectDisposedException)
            {
                Log.Infof($"PERF: Renaming {_obj.ObjectName()} from {src.ObjectName()} failed: {e.Message}; falling back to copying");
            }
            Exception? copyErr = null;
            try
            {
                attrs = _obj.CopyFrom(src, Gcs.ContentType, "STANDARD", ctx);
            }
            catch (Exception e) when (e is not ObjectDisposedException)
            {
                copyErr = e;
                attrs = new ObjectAttrs();
            }
            GoDelete(nodes[0]);
            if (copyErr is not null)
            {
                return GoErr.FromMessage($"failed to copy {_obj.ObjectName()} from {src.ObjectName()}: {copyErr.Message}");
            }
            Log.Debugf($"Copied {_obj.ObjectName()} ({attrs.Size / (double)(1 << 20):F1} MiB) from {src.ObjectName()}");
            return Errno.NOERRNO;
        }

        // Build a new composition tree with remaining objects.
        (ComposeBranch root, List<ComposeBranch> newReadyBranches) = BuildFinalCompositionTree(nodes, levelBase);

        // Perform remaining composition.
        foreach (ComposeBranch branch in newReadyBranches)
        {
            if (!_composes.Enter())
            {
                return GoErr.FromMessage("ParallelWriter.composes.Enter failed unexpectedly");
            }
            StartCompose(ctx, branch);
        }
        _composes.Close();
        if (Volatile.Read(ref _composeErr) is { } ferr)
        {
            // Delete temporary files.
            GoDeleteRecursive(root);
            return ComposeFailure(ferr);
        }
        return Errno.NOERRNO;
    }

    private static Errno ComposeFailure(Exception err)
    {
        if (GcsErrors.HttpCodeFromError(err, out int code) && GcsErrors.IsPermissionDeniedCode(code))
        {
            Log.Infof($"gcs.ParallelWriter.Finalize returning EACCES for composition error: {err.Message}");
            return Errno.EACCES;
        }
        return GoErr.FromMessage($"object composition failed: {err.Message}");
    }

    // Preconditions: all leaves are ready; no writes are enqueued or
    // inflight, and all writes have completed successfully.
    private List<ComposeNode> GetEventuallyReadyNodes()
    {
        var nodes = new List<ComposeNode>();
        List<ComposeLevel> levels = _levels!;
        for (int levelIndex = levels.Count - 1; levelIndex >= 0; levelIndex--)
        {
            if (levels[levelIndex].FirstPart is not { } node)
            {
                continue;
            }
            while (true)
            {
                lock (node.ReadyMu)
                {
                    if (node.Ready)
                    {
                        nodes.Add(node);
                        break;
                    }
                    // By precondition, node must be a branch.
                    var branch = (ComposeBranch)node;
                    if (branch.IsRecursivelyFull())
                    {
                        nodes.Add(branch);
                        break;
                    }
                    for (int i = 0; i < branch.PartsLen - 1; i++)
                    {
                        nodes.Add(branch.Parts[i]!);
                    }
                    node = branch.Parts[branch.PartsLen - 1]!;
                }
            }
        }
        return nodes;
    }

    // Preconditions: nodes.Count > 1.
    private (ComposeBranch Root, List<ComposeBranch> ReadyBranches) BuildFinalCompositionTree(List<ComposeNode> nodesIn, int levelBase)
    {
        // Each composition takes ComposeMax sources, except at most one
        // sub-maximal composition, formed from the next lowest-indexed nodes
        // after those delayed until the final composition.
        var readyBranches = new List<ComposeBranch>();
        ComposeNode[] nodes = [.. nodesIn];
        int start = 0;
        int subMaxReduction = (nodes.Length - 1) % (ComposeMax - 1);
        int subMaxParts = 0;
        if (subMaxReduction != 0)
        {
            subMaxParts = subMaxReduction + 1;
        }
        int levelIndex = 0;
        while (true)
        {
            int len = nodes.Length - start;
            int maxParts = len - subMaxParts;
            int numFullBranches = maxParts / ComposeMax;
            int numLeftoverNodes = maxParts - (numFullBranches * ComposeMax);
            int numNextNodes = numLeftoverNodes + numFullBranches;
            if (subMaxParts != 0)
            {
                numNextNodes++;
            }
            List<ComposeNode>? nextNodes = null;
            if (numNextNodes > 1)
            {
                nextNodes = new List<ComposeNode>(numNextNodes);
                for (int i = 0; i < numLeftoverNodes; i++)
                {
                    nextNodes.Add(nodes[start + i]);
                }
            }
            start += numLeftoverNodes;
            ulong partIndex = 0;
            while (start != nodes.Length)
            {
                int numParts = ComposeMax;
                if (subMaxParts != 0)
                {
                    numParts = subMaxParts;
                    subMaxParts = 0;
                }
                ObjectHandle parentObj = numNextNodes == 1 ? _obj : _bucket.Object(MakePartName(levelBase + levelIndex, partIndex));
                var parent = new ComposeBranch(parentObj)
                {
                    Mixed = true,
                    PartsMax = (uint)numParts,
                    PartsLen = (uint)numParts,
                };
                // Go: copy(parent.parts[:], nodes), which copies up to
                // ComposeMax nodes.
                Array.Copy(nodes, start, parent.Parts, 0, Math.Min(ComposeMax, nodes.Length - start));
                uint parentPartsReady = 0;
                for (int i = 0; i < numParts; i++)
                {
                    ComposeNode node = nodes[start + i];
                    lock (node.ReadyMu)
                    {
                        node.Parent = parent;
                        if (node.Ready)
                        {
                            parentPartsReady = parent.PartsReadyAdd(1);
                        }
                    }
                }
                if (parentPartsReady == parent.PartsMax)
                {
                    readyBranches.Add(parent);
                }
                if (numNextNodes == 1)
                {
                    return (parent, readyBranches);
                }
                nextNodes!.Add(parent);
                start += numParts;
                partIndex++;
            }
            // Continue to the next level.
            nodes = [.. nextNodes!];
            start = 0;
            levelIndex++;
        }
    }

    private string NameTempObjsForLogging(List<ObjectHandle> objs, bool mixed)
    {
        static string Tail(string name, int skip) => Encoding.UTF8.GetString(Encoding.UTF8.GetBytes(name).AsSpan(skip));
        if (objs.Count == 0)
        {
            return "[]";
        }
        if (objs.Count == 1)
        {
            return $"[{Tail(objs[0].ObjectName(), _tmpFmtPrefixLen)}]";
        }
        if (!mixed)
        {
            return $"{Tail(objs[0].ObjectName(), _tmpFmtPrefixLen)} through {Tail(objs[^1].ObjectName(), _tmpFmtPrefixLen)}";
        }
        var b = new StringBuilder("[");
        string sep = "";
        foreach (ObjectHandle obj in objs)
        {
            b.Append(sep).Append(Tail(obj.ObjectName(), _tmpFmtPrefixLen));
            sep = " ";
        }
        return b.Append(']').ToString();
    }

    private void WriterMain()
    {
        CancellationToken ctx = _writerCtx.Token;
        // storage writers with ChunkSize 0 do not retry, so retries and
        // backoff happen here, with the defaults of gax-go and gensupport.
        var bo = new ExponentialBackOff
        {
            InitialInterval = 50_000_000,
            RandomizationFactor = 1.0,
            Multiplier = 2.0,
            MaxInterval = 15_000_000_000,
            MaxElapsedTime = 32_000_000_000,
        };
        try
        {
            while (true)
            {
                ComposeLeaf sub = _subs.Take(ctx);
                bo.Reset();
                ulong done;
                Exception? doneErr;
                while (true)
                {
                    StorageWriter sw = sub.Obj.NewWriter(ctx);
                    sw.ChunkSize = 0;
                    // Set Content-Type explicitly to avoid wasting time on
                    // Content-Type autodetection.
                    sw.ContentType = Gcs.ContentType;
                    // Temporary objects have standard storage class to avoid
                    // early deletion fees.
                    sw.StorageClass = "STANDARD";
                    done = 0;
                    Exception? writeErr = null;
                    int count = sub.Src.NumMappings();
                    for (int i = 0; i < count; i++)
                    {
                        int n = sw.Write(Stateio.SliceFromIovec(sub.Src.MappingAt(i)), out Exception? err);
                        done += (ulong)n;
                        if (err is not null)
                        {
                            writeErr = err;
                            break;
                        }
                    }
                    Exception? closeErr = sw.Close();
                    // Only return the first error.
                    doneErr = writeErr ?? closeErr;
                    if (doneErr is null)
                    {
                        // Set the generation so that the object can be deleted
                        // even if the bucket has object versioning enabled.
                        sub.Obj = sub.Obj.Generation(sw.Attrs()!.Generation);
                        // Mark this leaf as ready, and initiate any composition
                        // that doing so unblocks.
                        ComposeBranch? readyParent = null;
                        lock (sub.ReadyMu)
                        {
                            sub.Ready = true;
                            if (sub.Parent is { } p && p.PartsReadyAdd(1) == p.PartsMax)
                            {
                                readyParent = p;
                            }
                        }
                        if (readyParent is not null && _composes.Enter())
                        {
                            StartCompose(ctx, readyParent);
                        }
                        break;
                    }
                    if (GcsErrors.ShouldRetry(doneErr))
                    {
                        long nbo = bo.NextBackOff();
                        if (nbo != ExponentialBackOff.Stop)
                        {
                            if (!ctx.WaitHandle.WaitOne(TimeSpan.FromTicks(nbo / 100)))
                            {
                                Log.Debugf($"Retrying temporary object write after error: {doneErr.Message}");
                                continue;
                            }
                            // Canceled: don't retry.
                        }
                    }
                    break;
                }
                Errno e = Errno.NOERRNO;
                if (doneErr is not null)
                {
                    if (GcsErrors.HttpCodeFromError(doneErr, out int code) && GcsErrors.IsPermissionDeniedCode(code))
                    {
                        Log.Infof($"gcs.ParallelWriter returning EACCES for error: {doneErr.Message}");
                        e = Errno.EACCES;
                    }
                    else
                    {
                        e = GcsErrors.ToErrno(doneErr);
                    }
                }
                _cmps.Add(new Completion(sub.ID, done, e), ctx);
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            _workers.Done();
        }
    }

    private void StartCompose(CancellationToken ctx, ComposeBranch branch) =>
        new Thread(() => Compose(ctx, branch)) { IsBackground = true, Name = "gcs.ParallelWriter.compose" }.Start();

    private void Compose(CancellationToken ctx, ComposeBranch branch)
    {
        try
        {
            var srcs = new List<ObjectHandle>(ComposeMax);
            while (true)
            {
                if (branch.PartsLen != branch.PartsMax || branch.PartsReady != branch.PartsMax)
                {
                    throw new InvalidOperationException($"composition got {branch.PartsReady}/{branch.PartsLen} ready parts, want {branch.PartsMax}/{branch.PartsMax}");
                }
                srcs.Clear();
                for (int i = 0; i < branch.PartsLen; i++)
                {
                    srcs.Add(branch.Parts[i]!.Obj);
                }
                ObjectAttrs? attrs = null;
                Exception? composeErr = null;
                try
                {
                    // The composite object has the storage class of its
                    // sources, so StorageClass is not set.
                    attrs = branch.Obj.Compose(srcs, Gcs.ContentType, ctx);
                }
                catch (Exception e) when (e is not ObjectDisposedException)
                {
                    composeErr = e is OperationCanceledException and not ContextCanceledException ? new ContextCanceledException() : e;
                }
                GoDelete(branch.Parts.AsSpan(0, (int)branch.PartsLen));
                if (composeErr is not null)
                {
                    Log.Warningf($"Composition of {branch.Obj.ObjectName()} from parts {NameTempObjsForLogging(srcs, branch.Mixed)} failed: {composeErr.Message}");
                    Interlocked.CompareExchange(ref _composeErr, composeErr, null);
                    break;
                }
                ObjectAttrs done = attrs!;
                Log.Debugf($"Composed {branch.Obj.ObjectName()} ({done.Size / (double)(1 << 20):F1} MiB) from parts {NameTempObjsForLogging(srcs, branch.Mixed)}");
                // Set the generation so that the object can be deleted even if
                // the bucket has object versioning enabled.
                branch.Obj = branch.Obj.Generation(done.Generation);
                ComposeBranch? readyParent = null;
                lock (branch.ReadyMu)
                {
                    branch.Ready = true;
                    if (branch.Parent is { } p && p.PartsReadyAdd(1) == p.PartsMax)
                    {
                        readyParent = p;
                    }
                    // Forget parts so that they can be garbage-collected.
                    Array.Clear(branch.Parts, 0, (int)branch.PartsLen);
                }
                if (readyParent is null)
                {
                    break;
                }
                // Recurse into the parent.
                branch = readyParent;
            }
        }
        finally
        {
            _composes.Leave();
        }
    }

    private void DeleterMain()
    {
        CancellationToken ctx = _deleterCtx.Token;
        try
        {
            while (true)
            {
                ObjectHandle obj = _delete.Take(ctx);
                // Deletions are not canceled by ParallelWriter cancellation or
                // closure.
                try
                {
                    obj.Delete(CancellationToken.None);
                }
                catch (Exception e) when (e is not ObjectDisposedException)
                {
                    Log.Warningf($"Deletion of {obj.ObjectName()} failed: {e.Message}");
                }
                _deletes.Done();
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            _workers.Done();
        }
    }

    private void GoDelete(ComposeNode? node)
    {
        // A part that a finished compose cleared is null and faults, as Go's
        // nil dereference panics.
        ComposeNode n = node!;
        lock (n.ReadyMu)
        {
            if (!n.Ready)
            {
                return;
            }
            n.Ready = false;
        }
        _deletes.Add(1);
        _delete.Add(n.Obj);
    }

    private void GoDelete(ReadOnlySpan<ComposeNode?> nodes)
    {
        foreach (ComposeNode? node in nodes)
        {
            GoDelete(node);
        }
    }

    private void GoDeleteRecursive(ComposeNode? node)
    {
        GoDelete(node);
        if (node is ComposeBranch branch)
        {
            foreach (ComposeNode? part in branch.Parts.AsSpan(0, (int)branch.PartsLen))
            {
                GoDeleteRecursive(part);
            }
        }
    }
}
