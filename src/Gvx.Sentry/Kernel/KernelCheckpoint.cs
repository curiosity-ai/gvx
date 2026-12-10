// Port of the checkpoint bookkeeping of pkg/sentry/kernel: kernel_restore.go
// (Saver, CheckpointGeneration, CheckpointWaitable, AddStateToCheckpoint,
// OnCheckpointAttempt, WaitForCheckpoint), and the save status, BeforeResume,
// ReceiveTaskStates, and SaveRestoreExecConfig of kernel.go and task_stop.go.

namespace Gvx.Sentry.Kernel;

/// <summary>Saves the kernel asynchronously (Go: kernel.Saver).</summary>
public interface ISaver
{
    /// <summary>Starts a checkpoint (Go: SaveAsync). Returns the error, or null.</summary>
    Exception? SaveAsync();

    /// <summary>Starts a filesystem checkpoint (Go: FSSave). Returns the error, or null.</summary>
    Exception? FSSave();
}

/// <summary>The latest checkpoint attempt or restore (Go: CheckpointGeneration).</summary>
/// <param name="Count">Incremented after each checkpoint attempt, failures included, and on restore.</param>
/// <param name="Restore">Whether the instance was restored from a checkpoint rather than resumed.</param>
public readonly record struct CheckpointGeneration(uint Count, bool Restore);

/// <summary>Configuration of the save/restore exec binary (Go: SaveRestoreExecConfig).</summary>
public sealed class SaveRestoreExecConfig
{
    /// <summary>The argv of the binary; argv[0] is its path.</summary>
    public string[] Argv { get; init; } = [];

    /// <summary>The timeout of the binary, in nanoseconds.</summary>
    public long Timeout { get; init; }

    /// <summary>The task the binary runs under.</summary>
    public Task? LeaderTask { get; init; }
}

/// <summary>Waits for a checkpoint to complete (Go: CheckpointWaitable).</summary>
public sealed class CheckpointWaitable
{
    private readonly Kernel _k;

    // Lock order: Kernel._checkpointMu precedes _mu.
    private readonly Lock _mu = new();

    // Not saved: waiters register again after a restore.
    private HashSet<Waiter>? _waiters;

    internal CheckpointWaitable(Kernel k) => _k = k;

    private sealed class Waiter(uint count, Action<CheckpointGeneration, Exception?> callback)
    {
        public readonly uint Count = count;
        public Action<CheckpointGeneration, Exception?>? Callback = callback;
    }

    /// <summary>
    /// Registers cb to run when the checkpoint generation reaches count
    /// (Go: Register). cb runs with internal locks held and must not call
    /// back into the kernel's checkpoint methods. Returns the key for
    /// <see cref="Unregister"/>.
    /// </summary>
    public object Register(Action<CheckpointGeneration, Exception?> cb, uint count)
    {
        var waiter = new Waiter(count, cb);
        lock (_mu)
        {
            (_waiters ??= new HashSet<Waiter>(ReferenceEqualityComparer.Instance)).Add(waiter);
        }

        // Publish the waiter before reading the generation to avoid missing
        // a checkpoint.
        CheckpointGeneration gen = _k.CheckpointGen();
        lock (_mu)
        {
            if (waiter.Callback is not null && count <= gen.Count)
            {
                // The checkpoint has already occurred.
                waiter.Callback(gen, null);
                waiter.Callback = null;
            }
        }
        return waiter;
    }

    /// <summary>Unregisters a waiter, even one whose callback ran (Go: Unregister).</summary>
    public void Unregister(object key)
    {
        lock (_mu)
        {
            _waiters?.Remove((Waiter)key);
            if (_waiters is { Count: 0 })
            {
                _waiters = null;
            }
        }
    }

    // The number of registered waiters, so tests can order a checkpoint
    // attempt after a registration.
    internal int WaiterCountForTest()
    {
        lock (_mu)
        {
            return _waiters?.Count ?? 0;
        }
    }

    // Go: signal.
    internal void Signal(CheckpointGeneration gen, Exception? err)
    {
        lock (_mu)
        {
            if (_waiters is null)
            {
                return;
            }
            foreach (Waiter w in _waiters)
            {
                if (w.Callback is not null && w.Count <= gen.Count)
                {
                    w.Callback(gen, err);
                    w.Callback = null;
                }
            }
        }
    }
}

public sealed partial class Kernel
{
    /// <summary>The save status of a successful save (Go: errSaved).</summary>
    public static readonly Exception ErrSaved = new InvalidOperationException("sandbox has been successfully saved");

    /// <summary>The save status of a successful autosave (Go: errAutoSaved).</summary>
    public static readonly Exception ErrAutoSaved = new InvalidOperationException("sandbox has been successfully auto-saved");

    private readonly Lock _checkpointMu = new();
    private Dictionary<object, object?>? _additionalCheckpointState;
    private ISaver? _saver;
    private CheckpointGeneration _checkpointGen;

    // Guarded by _extMu: null, ErrSaved, ErrAutoSaved, or the save error.
    private Exception? _saveStatus;

    private CheckpointWaitable? _checkpointWait;

    /// <summary>Waits for checkpoints to complete (Go: CheckpointWait).</summary>
    public CheckpointWaitable CheckpointWait
    {
        get
        {
            if (_checkpointWait is null)
            {
                Interlocked.CompareExchange(ref _checkpointWait, new CheckpointWaitable(this), null);
            }
            return _checkpointWait;
        }
    }

    /// <summary>The save/restore exec binary configuration, or null (Go: SaveRestoreExecConfig).</summary>
    public SaveRestoreExecConfig? SaveRestoreExecConfig { get; set; }

    /// <summary>Adds a key-value pair to checkpoint (Go: AddStateToCheckpoint).</summary>
    public void AddStateToCheckpoint(object key, object? v)
    {
        lock (_checkpointMu)
        {
            (_additionalCheckpointState ??= [])[key] = v;
        }
    }

    /// <summary>Pops a key-value pair of the additional checkpoint state, or returns null (Go: PopCheckpointState).</summary>
    public object? PopCheckpointState(object key)
    {
        lock (_checkpointMu)
        {
            if (_additionalCheckpointState is not null && _additionalCheckpointState.Remove(key, out object? v))
            {
                return v;
            }
            return null;
        }
    }

    // The number of additional checkpoint state entries, for the save.
    internal int AdditionalCheckpointStateCount()
    {
        lock (_checkpointMu)
        {
            return _additionalCheckpointState?.Count ?? 0;
        }
    }

    /// <summary>Sets the kernel's saver (Go: SetSaver).</summary>
    public void SetSaver(ISaver? s)
    {
        lock (_checkpointMu)
        {
            _saver = s;
        }
    }

    /// <summary>The kernel's saver (Go: Saver).</summary>
    public ISaver? Saver()
    {
        lock (_checkpointMu)
        {
            return _saver;
        }
    }

    /// <summary>The current checkpoint generation (Go: CheckpointGen).</summary>
    public CheckpointGeneration CheckpointGen()
    {
        lock (_checkpointMu)
        {
            return _checkpointGen;
        }
    }

    // Sets the generation that a restore loads.
    internal void SetCheckpointGenForLoad(CheckpointGeneration gen)
    {
        lock (_checkpointMu)
        {
            _checkpointGen = gen;
        }
    }

    /// <summary>Increments the checkpoint generation upon restore (Go: IncCheckpointGenOnRestore).</summary>
    public void IncCheckpointGenOnRestore()
    {
        lock (_checkpointMu)
        {
            _checkpointGen = new CheckpointGeneration(_checkpointGen.Count + 1, true);
            CheckpointWait.Signal(_checkpointGen, null);
        }
    }

    /// <summary>Records a completed checkpoint attempt with its error, or null (Go: OnCheckpointAttempt).</summary>
    public void OnCheckpointAttempt(Exception? err)
    {
        if (err is null)
        {
            Log.Infof($"Checkpoint completed successfully.");
        }
        else
        {
            Log.Warningf($"Checkpoint attempt failed with error: {err.Message}");
        }
        lock (_checkpointMu)
        {
            _checkpointGen = new CheckpointGeneration(_checkpointGen.Count + 1, false);
            CheckpointWait.Signal(_checkpointGen, err);
        }
    }

    /// <summary>
    /// Waits for the next checkpoint generation or an error notification and
    /// returns the reported error (Go: WaitForCheckpoint).
    /// </summary>
    public Exception? WaitForCheckpoint()
    {
        Exception? result = null;
        using var done = new ManualResetEventSlim();
        object key = CheckpointWait.Register((_, err) =>
        {
            result = err;
            done.Set();
        }, CheckpointGen().Count + 1);
        try
        {
            done.Wait();
            return result;
        }
        finally
        {
            CheckpointWait.Unregister(key);
        }
    }

    /// <summary>Signals every checkpoint waiter with err (Go: SignalAllCheckpointWaiters).</summary>
    public void SignalAllCheckpointWaiters(Exception? err) =>
        CheckpointWait.Signal(new CheckpointGeneration(uint.MaxValue, false), err);

    /// <summary>
    /// The sandbox save status (Go: SaveStatus): whether it was saved, whether
    /// autosave saved it, and otherwise the error that made the kernel exit
    /// during the save.
    /// </summary>
    public (bool Saved, bool Autosaved, Exception? Err) SaveStatus()
    {
        lock (_extMu)
        {
            if (_saveStatus is null)
            {
                return (false, false, null);
            }
            if (ReferenceEquals(_saveStatus, ErrSaved))
            {
                return (true, false, null);
            }
            if (ReferenceEquals(_saveStatus, ErrAutoSaved))
            {
                return (true, true, null);
            }
            return (false, false, _saveStatus);
        }
    }

    /// <summary>Marks the save successful, unless a status is set (Go: SetSaveSuccess).</summary>
    public void SetSaveSuccess(bool autosave)
    {
        lock (_extMu)
        {
            _saveStatus ??= autosave ? ErrAutoSaved : ErrSaved;
        }
    }

    /// <summary>Records the error that made the kernel exit during the save, unless a status is set (Go: SetSaveError).</summary>
    public void SetSaveError(Exception err)
    {
        lock (_extMu)
        {
            _saveStatus ??= err;
        }
    }

    /// <summary>Reports whether the kernel is paused (Go: IsPaused).</summary>
    public bool IsPaused()
    {
        TaskSet ts = Tasks!;
        ts.Mu.Lock();
        try
        {
            return ts.StopCount > 0;
        }
        finally
        {
            ts.Mu.Unlock();
        }
    }

    /// <summary>Runs before the kernel resumes after a save (Go: BeforeResume).</summary>
    public void BeforeResume(IContext ctx) => _vfs.BeforeResume(ctx);

    /// <summary>
    /// Receives the full states of every task (Go: ReceiveTaskStates and
    /// TaskSet.PullFullState). Precondition: the kernel is paused.
    /// </summary>
    public void ReceiveTaskStates()
    {
        lock (_extMu)
        {
            TaskSet ts = Tasks!;
            ts.Mu.Lock();
            try
            {
                if (ts.Root is null)
                {
                    return;
                }
                foreach (Task t in ts.Root.Tids.Keys)
                {
                    if (t.MemoryManager() is { } mm)
                    {
                        _ = t.P.PullFullState(mm.AddressSpace()!, t.Arch());
                    }
                }
            }
            finally
            {
                ts.Mu.Unlock();
            }
        }
    }

    /// <summary>
    /// Receives the full states of every task and reports the failures in
    /// thread ID order (Go: ReceiveTaskStatesChecked and
    /// TaskSet.PullFullStateChecked), or null. Precondition: the kernel is
    /// paused.
    /// </summary>
    public Exception? ReceiveTaskStatesChecked()
    {
        lock (_extMu)
        {
            TaskSet ts = Tasks!;
            var failures = new List<(ThreadID Tid, Exception Err)>();
            ts.Mu.Lock();
            try
            {
                if (ts.Root is null)
                {
                    return null;
                }
                foreach ((Task t, ThreadID tid) in ts.Root.Tids)
                {
                    if (t.MemoryManager() is { } mm && t.P.PullFullState(mm.AddressSpace()!, t.Arch()) is { } err)
                    {
                        failures.Add((tid, err));
                    }
                }
            }
            finally
            {
                ts.Mu.Unlock();
            }
            if (failures.Count == 0)
            {
                return null;
            }
            failures.Sort(static (a, b) => a.Tid.Value.CompareTo(b.Tid.Value));
            return new InvalidOperationException(string.Join("\n", failures.Select(static f => $"pull task {f.Tid.Value} state: {f.Err.Message}")));
        }
    }

    // Go: armSeccompRestartSyscallBypasses. Arms the bypass for every task
    // that a checkpoint quiesced outside an internal stop. Precondition: the
    // kernel is paused.
    private void ArmSeccompRestartSyscallBypasses()
    {
        TaskSet ts = Tasks!;
        ts.Mu.RLock();
        try
        {
            if (ts.Root is null)
            {
                return;
            }
            foreach (Task t in ts.Root.Tids.Keys)
            {
                lock (t.Tg.SignalHandlers().Mu)
                {
                    if (t.Stop is null)
                    {
                        t.ArmSeccompRestartSyscallBypass();
                    }
                }
            }
        }
        finally
        {
            ts.Mu.RUnlock();
        }
    }
}

public sealed partial class Task
{
    // Go: armSeccompRestartSyscallBypass.
    internal void ArmSeccompRestartSyscallBypass()
    {
        if (!HaveSyscallReturn || Volatile.Read(ref _seccomp) is null)
        {
            return;
        }
        if (Signals.SyscallRestartErrorFromReturn(Arch().Return(), out Errors.Errno sre) && sre == Errors.Errno.ERESTART_RESTARTBLOCK)
        {
            BypassSeccompRestartSyscall = true;
        }
    }
}
