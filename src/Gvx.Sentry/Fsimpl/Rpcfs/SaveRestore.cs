// Port of pkg/sentry/fsimpl/rpcfs/save_restore.go: the lifecycle Handle,
// the restore configuration, the save quiesce barrier, and client attach
// and detach.

using Gvx.Errors;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using SyncLock = System.Threading.Lock;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Sentry.Fsimpl.Rpcfs;

/// <summary>A pre-opened rpcfs backend to attach during restore (Go: RestoreClient).</summary>
public struct RestoreClient
{
    public IClient? Client;
    public string Label;
    public bool ReadOnly;
    public bool SingleFile;
}

/// <summary>The rpcfs restore configuration of Kernel.LoadFrom (Go: RestoreConfig).</summary>
public sealed class RestoreConfig
{
    /// <summary>The context key of the configuration (Go: CtxRestoreConfig).</summary>
    public static readonly object CtxRestoreConfig = new();

    /// <summary>
    /// Pre-opened clients by guest mount target. Targets absent here restore
    /// detached and return EIO until AttachClient runs.
    /// </summary>
    public Dictionary<string, RestoreClient> Clients = [];

    /// <summary>Called once for every mounted restored rpcfs filesystem.</summary>
    public Action<Handle>? OnRestored;

    private readonly SyncLock _claimMu = new();
    private HashSet<string>? _claimed;

    // Go: claimTarget.
    internal string? ClaimTarget(string target)
    {
        lock (_claimMu)
        {
            _claimed ??= [];
            if (!_claimed.Add(target))
            {
                return $"rpcfs: duplicate restored filesystem claiming target {GoText.Quote(target)}";
            }
            return null;
        }
    }

    /// <summary>Returns a copy of ctx carrying cfg for CompleteRestore (Go: WithRestoreConfig).</summary>
    public static IContext WithRestoreConfig(IContext ctx, RestoreConfig cfg) => Context.WithValue(ctx, CtxRestoreConfig, cfg);

    /// <summary>The RestoreConfig attached to ctx, or null (Go: RestoreConfigFromContext).</summary>
    public static RestoreConfig? FromContext(IContext ctx) => ctx.Value(CtxRestoreConfig) as RestoreConfig;
}

/// <summary>Lifecycle controls of a mounted or restored rpcfs filesystem (Go: Handle).</summary>
public sealed class Handle
{
    private readonly RpcfsFilesystem _fs;

    internal Handle(RpcfsFilesystem fs) => _fs = fs;

    /// <summary>A Handle for fs when it is an rpcfs filesystem (Go: HandleOf).</summary>
    public static Handle? Of(VfsFilesystem? fs) => fs?.Impl() is RpcfsFilesystem impl ? new Handle(impl) : null;

    /// <summary>The guest mount target path recorded for the filesystem.</summary>
    public string Target()
    {
        lock (_fs.ClientMu)
        {
            return _fs.Target;
        }
    }

    /// <summary>
    /// Clears the recorded target, so a lazily unmounted filesystem that
    /// lives on behind open files is never reclaimed as a live mount after
    /// checkpoint and restore.
    /// </summary>
    public void MarkUnmounted()
    {
        lock (_fs.ClientMu)
        {
            _fs.Target = "";
        }
    }

    /// <summary>The current client label, typically the host path.</summary>
    public string Label()
    {
        lock (_fs.ClientMu)
        {
            return _fs.Label;
        }
    }

    /// <summary>Reports whether the filesystem is read-only.</summary>
    public bool ReadOnly() => _fs.IsReadOnly(null);

    /// <summary>Reports whether the filesystem itself was created read-only.</summary>
    public bool BackingReadOnly() => _fs.ReadOnly;

    /// <summary>Reports whether the mount exposes a single regular file.</summary>
    public bool SingleFile() => _fs.SingleFile;

    /// <summary>Reports whether no client is attached.</summary>
    public bool Detached() => _fs.IsDetached();

    /// <summary>
    /// Blocks new RPCs and waits until in-flight RPCs and notify deliveries
    /// finish, so the filesystem is immutable during a save.
    /// </summary>
    public void QuiesceForSave() => _fs.QuiesceForSave();

    /// <summary>Lifts the save barrier and reconciles pending watches.</summary>
    public Errno ResumeAfterSave() => _fs.ResumeAfterSave();

    /// <summary>Stops the host watcher and detaches and closes the client, keeping guest watch records.</summary>
    public void DetachClient() => _fs.DetachClient();

    /// <summary>Binds client to the filesystem and re-registers active guest watches.</summary>
    public Errno AttachClient(IClient? client, bool readOnly, string label) => _fs.AttachClient(client, readOnly, label);
}

internal sealed partial class RpcfsFilesystem : IFilesystemImplPrepareSave, IFilesystemImplBeforeResume, IFilesystemImplSaveRestoreExtension
{
    internal bool IsDetached()
    {
        lock (ClientMu)
        {
            return _client is null;
        }
    }

    // Go: quiesceForSave.
    internal void QuiesceForSave()
    {
        ManualResetEventSlim? wait = null;
        lock (ClientMu)
        {
            if (!_quiesced)
            {
                _quiesced = true;
                _quiesceCh = new ClosedChan();
            }
            if (_inFlight > 0)
            {
                _inFlightZero ??= new ManualResetEventSlim();
                wait = _inFlightZero;
            }
        }
        wait?.Wait();
    }

    // Go: resumeAfterSave.
    internal Errno ResumeAfterSave()
    {
        lock (ClientMu)
        {
            if (_quiesced)
            {
                _quiesced = false;
                _quiesceCh?.Close();
                _quiesceCh = null;
            }
        }
        SignalWatchReconcile();
        return Errno.NOERRNO;
    }

    // Go: detachClientLocked. ClientLifecycleMu is held.
    private void DetachClientLocked()
    {
        IClient? oldClient;
        IWatchClient? oldWatcher;
        CancellationTokenSource? oldCancel;
        ManualResetEventSlim? oldDone;
        lock (ClientMu)
        {
            oldClient = _client;
            oldWatcher = _watcher;
            oldCancel = _watchCts;
            oldDone = _watchDone;
            _client = null;
            _watcher = null;
            _clientReadOnly = false;
            _watchCts = null;
            _watchNotify = null;
            _watchDone = null;
            if (_quiesced)
            {
                _quiesced = false;
                _quiesceCh?.Close();
                _quiesceCh = null;
            }
        }
        oldWatcher?.SetNotifyHandler(null);
        oldCancel?.Cancel();
        // Close the client before waiting for the watch loop, so a watch
        // RPC blocked on the transport ends at once.
        _ = oldClient?.Close();
        oldDone?.Wait();
        lock (_watchMu)
        {
            _watchSynced.Clear();
        }
    }

    // Go: detachClient.
    internal void DetachClient()
    {
        lock (ClientLifecycleMu)
        {
            DetachClientLocked();
        }
    }

    // Go: attachClient.
    internal Errno AttachClient(IClient? client, bool readOnly, string label)
    {
        lock (ClientLifecycleMu)
        {
            return AttachClientLocked(client, readOnly, label);
        }
    }

    // Go: attachClientLocked.
    private Errno AttachClientLocked(IClient? client, bool readOnly, string label)
    {
        if (client is null)
        {
            DetachClientLocked();
            return Errno.NOERRNO;
        }
        if (!readOnly && ReadOnly)
        {
            return Errno.EROFS;
        }
        DetachClientLocked();
        bool hasWatched;
        lock (_watchMu)
        {
            if (_watchClosed)
            {
                _ = client.Close();
                return Errno.EIO;
            }
            _watchSynced.Clear();
            hasWatched = _watched.Count > 0;
        }
        long maxChunk = Rpcfs.DefaultChunkSize;
        if (client is IChunkSizer cs)
        {
            long n = cs.MaxChunkBytes();
            if (n >= 512)
            {
                maxChunk = n;
            }
        }
        var wc = client as IWatchClient;
        CancellationTokenSource? cts = null;
        Notification? notify = null;
        ManualResetEventSlim? done = null;
        if (wc is not null)
        {
            cts = new CancellationTokenSource();
            notify = new Notification();
            done = new ManualResetEventSlim();
        }
        lock (ClientMu)
        {
            _client = client;
            _watcher = wc;
            _clientReadOnly = readOnly;
            _maxChunk = maxChunk;
            if (!string.IsNullOrEmpty(label))
            {
                Label = label;
            }
            _watchCts = cts;
            _watchNotify = notify;
            _watchDone = done;
        }
        if (wc is not null)
        {
            wc.SetNotifyHandler(DeliverNotify);
            StartWatchLoop(cts!, notify!, done!);
            if (hasWatched)
            {
                SignalWatchReconcile();
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>Quiesces the filesystem for a save (Go: PrepareSave).</summary>
    public void PrepareSave(IContext ctx) => QuiesceForSave();

    /// <summary>Lifts the save barrier (Go: BeforeResume).</summary>
    public void BeforeResume(IContext ctx) => _ = ResumeAfterSave();

    /// <summary>
    /// Reattaches the pre-configured client of the filesystem's target and
    /// reports the handle (Go: CompleteRestore). Errors that Go builds with
    /// fmt.Errorf throw a CompleteRestoreException.
    /// </summary>
    public Errno CompleteRestore(IContext ctx)
    {
        lock (_watchMu)
        {
            _watchSynced = [];
        }
        string target;
        lock (ClientMu)
        {
            target = Target;
        }
        if (target.Length == 0)
        {
            // Lazily unmounted filesystems stay detached and are never
            // reclaimed as live mounts.
            return Errno.NOERRNO;
        }
        RestoreConfig? cfg = RestoreConfig.FromContext(ctx);
        if (cfg is null)
        {
            return Errno.NOERRNO;
        }
        if (cfg.ClaimTarget(target) is { } dup)
        {
            throw new CompleteRestoreException(dup);
        }
        if (cfg.Clients.TryGetValue(target, out RestoreClient rc) && rc.Client is not null)
        {
            if (rc.SingleFile != SingleFile)
            {
                throw new CompleteRestoreException($"rpcfs: restore target {GoText.Quote(target)} singleFile={(rc.SingleFile ? "true" : "false")} does not match saved singleFile={(SingleFile ? "true" : "false")}");
            }
            if (!rc.ReadOnly && ReadOnly)
            {
                throw new CompleteRestoreException($"rpcfs: restore target {GoText.Quote(target)} is read-only in checkpoint and cannot attach read-write");
            }
            if (rc.ReadOnly)
            {
                // Keep the narrowed read-only policy in the saved state, so a
                // chained checkpoint cannot widen it back to read-write.
                ReadOnly = true;
            }
            Errno err = AttachClient(rc.Client, rc.ReadOnly, rc.Label ?? "");
            if (err != Errno.NOERRNO)
            {
                throw new CompleteRestoreException($"rpcfs: attach restore client for {GoText.Quote(target)}: {err.Message()}", err);
            }
        }
        cfg.OnRestored?.Invoke(new Handle(this));
        return Errno.NOERRNO;
    }
}

/// <summary>A CompleteRestore failure with Go's fmt.Errorf text.</summary>
public sealed class CompleteRestoreException(string message, Errno cause = Errno.NOERRNO) : Exception(message)
{
    /// <summary>The wrapped errno, or NOERRNO.</summary>
    public Errno Cause { get; } = cause;
}
