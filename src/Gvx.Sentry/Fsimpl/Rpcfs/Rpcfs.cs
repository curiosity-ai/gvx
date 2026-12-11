// Port of pkg/sentry/fsimpl/rpcfs/rpcfs.go (the client interfaces, the
// filesystem type, the RPC bridge, the watch reconciler, and the dentry): a
// VFS filesystem backed by a remote client over the gvx-ctrl/2 control
// socket, so an unlocked client can expose a host directory to a
// locked-down sandbox. The filesystem operations are in RpcfsOps.cs, the
// file descriptions in Files.cs, and the save and restore hooks in
// SaveRestore.cs.
//
// Paths and names are Latin-1 strings that hold one guest byte per char.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using FileMode = Gvx.Abi.FileMode;
using KTask = Gvx.Sentry.Kernel.Task;
using RWMutex = Gvx.Sync.RWMutex;
using SyncLock = System.Threading.Lock;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsPkg = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Rpcfs;

/// <summary>Package-level constants and constructors of rpcfs.</summary>
public static class Rpcfs
{
    /// <summary>The VFS filesystem type name reported in /proc/mounts.</summary>
    public const string Name = "rpcfs";

    internal const ulong RpcfsMagic = 0x72706366; // "rpcf"
    internal const long DefaultChunkSize = 64 << 10;

    /// <summary>
    /// Constructs a directory-rooted rpcfs filesystem backed by client. The
    /// caller owns one reference on both the returned Filesystem and root
    /// Dentry (Go: NewFilesystem).
    /// </summary>
    public static Errno NewFilesystem(IContext ctx, VirtualFilesystem vfsObj, IClient client, string label, bool readOnly, out VfsFilesystem? fs, out VfsDentry? root) =>
        NewFilesystemWithOptions(ctx, vfsObj, client, new Options { Label = label, ReadOnly = readOnly }, out fs, out root);

    /// <summary>
    /// Constructs an rpcfs filesystem backed by client with explicit
    /// directory or single-file mount options (Go: NewFilesystemWithOptions).
    /// </summary>
    public static Errno NewFilesystemWithOptions(IContext ctx, VirtualFilesystem vfsObj, IClient? client, Options opts, out VfsFilesystem? fs, out VfsDentry? root)
    {
        fs = null;
        root = null;
        if (client is null)
        {
            return Errno.EINVAL;
        }
        var rootEntry = new Entry { Ino = 1, Mode = Linux.S_IFDIR | 0x1ED /* 0755 */, Nlink = 2 };
        if (opts.SingleFile)
        {
            rootEntry = new Entry { Ino = 1, Mode = Linux.S_IFREG | 0x1A4 /* 0644 */, Nlink = 1 };
        }
        Errno err = vfsObj.GetAnonBlockDevMinor(out uint devMinor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        long maxChunk = DefaultChunkSize;
        if (client is IChunkSizer cs)
        {
            long n = cs.MaxChunkBytes();
            if (n >= 512)
            {
                maxChunk = n;
            }
        }
        var rfs = new RpcfsFilesystem(opts.Target, opts.Label, opts.ReadOnly, opts.SingleFile, devMinor, maxChunk, client);
        if (client is IWatchClient wc)
        {
            rfs.StartWatcher(wc);
        }
        rfs.Vfsfs.Init(vfsObj, new FilesystemType(), rfs);
        rfs.Root = rfs.NewDentry(null, "", rootEntry);
        // One ref for fs.root, one ref returned to the caller for the mount.
        rfs.Root.SetRefs(2);
        fs = rfs.Vfsfs;
        root = rfs.Root.Vfsd;
        return Errno.NOERRNO;
    }

    internal static string FromBytes(ReadOnlySpan<byte> b) => Encoding.Latin1.GetString(b);

    internal static byte[] ToBytes(string s) => Encoding.Latin1.GetBytes(s);

    // Go: synthIno, an FNV-1a hash of the relative path.
    internal static ulong SynthIno(string rel)
    {
        ulong h = 14695981039346656037UL;
        foreach (char c in rel)
        {
            h ^= (byte)c;
            h *= 1099511628211UL;
        }
        return h == 0 ? 1 : h;
    }

    // Go: joinRel.
    internal static string JoinRel(string parentRel, string name)
    {
        if (parentRel.Length == 0 || parentRel == ".")
        {
            return name;
        }
        return GoPath.Join(parentRel, name);
    }

    // Go: cleanNotifyPath.
    internal static string CleanNotifyPath(string raw)
    {
        string p = GoPath.Clean("/" + (raw.StartsWith('/') ? raw[1..] : raw));
        string rel = p.StartsWith('/') ? p[1..] : p;
        return rel.Length == 0 ? "." : rel;
    }

    // Go: direntTypeFromMode.
    internal static byte DirentTypeFromMode(uint mode) => (mode & Linux.S_IFMT) switch
    {
        Linux.S_IFDIR => Linux.DT_DIR,
        Linux.S_IFLNK => Linux.DT_LNK,
        Linux.S_IFREG => Linux.DT_REG,
        Linux.S_IFIFO => Linux.DT_FIFO,
        Linux.S_IFSOCK => Linux.DT_SOCK,
        Linux.S_IFCHR => Linux.DT_CHR,
        Linux.S_IFBLK => Linux.DT_BLK,
        _ => Linux.DT_UNKNOWN,
    };
}

/// <summary>Configures an rpcfs filesystem instance (Go: Options).</summary>
public struct Options
{
    public string Target;
    public string Label;
    public bool ReadOnly;
    public bool SingleFile;
}

/// <summary>One file or directory returned by the remote client (Go: Entry).</summary>
public struct Entry
{
    public string? Name;
    public ulong Ino;
    public uint Mode;
    public long Size;
    public uint Nlink;
    public uint UID;
    public uint GID;
    public long AtimeNS;
    public long MtimeNS;
    public long CtimeNS;
    public string? LinkTarget;
}

/// <summary>One host-side change reported by an IWatchClient (Go: NotifyEvent).</summary>
public struct NotifyEvent
{
    public string Path;
    public string Name;
    public uint Mask;
    public uint Cookie;
}

/// <summary>
/// An optional extension of IClient that reports the largest payload per
/// Read or Write RPC of the transport (Go: ChunkSizer).
/// </summary>
public interface IChunkSizer
{
    long MaxChunkBytes();
}

/// <summary>
/// An optional extension of IClient that relays host change notifications
/// to guest inotify watchers (Go: WatchClient).
/// </summary>
public interface IWatchClient
{
    Errno Watch(CancellationToken ct, string relPath);

    Errno Unwatch(CancellationToken ct, string relPath);

    void SetNotifyHandler(Action<NotifyEvent>? fn);
}

/// <summary>
/// Filesystem RPCs against an unlocked host peer (Go: Client). Errors are
/// Linux errnos; Read reports the end of the file as GoErr.EOF.
/// </summary>
public interface IClient
{
    Errno Stat(CancellationToken ct, string relPath, out Entry e);

    Errno Readdir(CancellationToken ct, string relPath, out List<Entry>? entries);

    Errno Read(CancellationToken ct, string relPath, long offset, long length, out byte[]? data);

    Errno Write(CancellationToken ct, string relPath, long offset, ReadOnlyMemory<byte> data, out long written);

    Errno Create(CancellationToken ct, string relPath, uint mode, uint flags, out Entry e);

    Errno Mkdir(CancellationToken ct, string relPath, uint mode);

    Errno Unlink(CancellationToken ct, string relPath);

    Errno Rmdir(CancellationToken ct, string relPath);

    Errno Rename(CancellationToken ct, string oldRel, string newRel);

    Errno Truncate(CancellationToken ct, string relPath, long size);

    Errno Chmod(CancellationToken ct, string relPath, uint mode);

    Errno Utimens(CancellationToken ct, string relPath, long atimeNS, long mtimeNS, bool setAtime, bool setMtime);

    Errno Readlink(CancellationToken ct, string relPath, out string target);

    Errno Symlink(CancellationToken ct, string target, string linkRel);

    Errno Close();
}

/// <summary>The rpcfs filesystem type (Go: FilesystemType).</summary>
public sealed class FilesystemType : IFilesystemType
{
    public string Name() => Rpcfs.Name;

    public void Release(IContext ctx)
    {
    }

    /// <summary>Rejects guest mount(2); rpcfs mounts are made only through NewFilesystem.</summary>
    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? fs, out VfsDentry? root)
    {
        fs = null;
        root = null;
        return Errno.EPERM;
    }
}

/// <summary>A Go chan struct{} that is only closed and received from.</summary>
internal sealed class ClosedChan
{
    private readonly Notification _n = new();
    private int _closed;

    public void Close()
    {
        Volatile.Write(ref _closed, 1);
        _n.Notify();
    }

    /// <summary>Blocks ctx until the channel is closed (Go ctx.Block(ch)).</summary>
    public Errno Block(IContext ctx)
    {
        if (Volatile.Read(ref _closed) != 0)
        {
            return Errno.NOERRNO;
        }
        Errno err = ctx.Block(_n);
        // A closed channel stays ready: pass the signal on to the next receiver.
        if (err == Errno.NOERRNO || Volatile.Read(ref _closed) != 0)
        {
            _n.Notify();
        }
        return err;
    }
}

/// <summary>An rpcfs filesystem (Go: filesystem).</summary>
internal sealed partial class RpcfsFilesystem : IFilesystemImpl, IMountSourceProvider
{
    public readonly VfsFilesystem Vfsfs = new();
    internal string Target;
    internal string Label;
    internal bool ReadOnly;
    internal readonly bool SingleFile;
    internal readonly uint DevMinor;
    private long _maxChunk;

    // ClientLifecycleMu serializes AttachClient, DetachClient, and Release.
    internal readonly SyncLock ClientLifecycleMu = new();

    // ClientMu is a leaf lock protecting the client, the watcher, the
    // quiesce state, the in-flight count, and the watcher generation.
    internal readonly SyncLock ClientMu = new();
    private IClient? _client;
    private IWatchClient? _watcher;
    private bool _clientReadOnly;
    private bool _quiesced;
    private ClosedChan? _quiesceCh;
    private long _inFlight;
    private ManualResetEventSlim? _inFlightZero;
    private CancellationTokenSource? _watchCts;
    private Notification? _watchNotify;
    private ManualResetEventSlim? _watchDone;

    // Mu protects the dentry child maps. Lock order: Mu before AncestryMu.
    internal readonly SyncLock Mu = new();

    // AncestryMu is a leaf lock protecting parent, name, and dead.
    internal RWMutex AncestryMu;
    internal RpcfsDentry? Root;

    // WatchOpMu serializes host Watch and Unwatch RPCs. Lock order:
    // WatchOpMu before WatchMu.
    private readonly SyncLock _watchOpMu = new();

    // WatchMu is a leaf lock protecting _watched, _watchSynced, and _watchClosed.
    private readonly SyncLock _watchMu = new();
    private Dictionary<RpcfsDentry, string> _watched = [];
    private HashSet<string> _watchSynced = [];
    private bool _watchClosed;

    internal RpcfsFilesystem(string target, string label, bool readOnly, bool singleFile, uint devMinor, long maxChunk, IClient client)
    {
        Target = target ?? "";
        Label = label ?? "";
        ReadOnly = readOnly;
        SingleFile = singleFile;
        DevMinor = devMinor;
        _maxChunk = maxChunk;
        _client = client;
    }

    // The watcher start of NewFilesystemWithOptions.
    internal void StartWatcher(IWatchClient wc)
    {
        var cts = new CancellationTokenSource();
        var notify = new Notification();
        var done = new ManualResetEventSlim();
        _watcher = wc;
        _watchCts = cts;
        _watchNotify = notify;
        _watchDone = done;
        wc.SetNotifyHandler(DeliverNotify);
        StartWatchLoop(cts, notify, done);
    }

    private void StartWatchLoop(CancellationTokenSource cts, Notification notify, ManualResetEventSlim done)
    {
        var t = new Thread(() => WatchLoop(cts, notify, done)) { IsBackground = true, Name = "rpcfs-watch" };
        t.Start();
    }

    // The RPC bridge (Go: doRPC): acquires the active client, blocking while
    // the filesystem is quiesced for a save, and runs fn. A task runs fn on
    // a pool thread so signals interrupt the wait, as Go runs it on a
    // goroutine; other contexts cannot be interrupted and run fn inline.
    internal Errno DoRPC(IContext ctx, Func<CancellationToken, IClient, Errno> fn)
    {
        Errno err = AcquireClient(ctx, out IClient? c);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (ctx is not KTask)
        {
            try
            {
                return fn(CancellationToken.None, c!);
            }
            finally
            {
                ReleaseInFlight();
            }
        }
        var call = new RpcCall(this, fn, c!);
        ThreadPool.UnsafeQueueUserWorkItem(call, preferLocal: false);
        Errno berr = ctx.Block(call.Done);
        if (berr != Errno.NOERRNO && !call.Finished)
        {
            call.Cts.Cancel();
            return berr == Errno.EINTR ? Errno.ERESTARTSYS : Errno.EINTR;
        }
        call.Cts.Cancel();
        return call.Result;
    }

    private sealed class RpcCall(RpcfsFilesystem fs, Func<CancellationToken, IClient, Errno> fn, IClient c) : IThreadPoolWorkItem
    {
        public readonly Notification Done = new();
        public readonly CancellationTokenSource Cts = new();
        public Errno Result;
        private int _finished;

        public bool Finished => Volatile.Read(ref _finished) != 0;

        public void Execute()
        {
            try
            {
                Result = fn(Cts.Token, c);
            }
            finally
            {
                fs.ReleaseInFlight();
                Volatile.Write(ref _finished, 1);
                Done.Notify();
            }
        }
    }

    // Go: acquireClient.
    private Errno AcquireClient(IContext ctx, out IClient? c)
    {
        while (true)
        {
            ClosedChan? ch;
            lock (ClientMu)
            {
                if (!_quiesced)
                {
                    c = _client;
                    if (c is null)
                    {
                        return Errno.EIO;
                    }
                    _inFlight++;
                    return Errno.NOERRNO;
                }
                ch = _quiesceCh;
            }
            Errno err = ch!.Block(ctx);
            if (err != Errno.NOERRNO)
            {
                c = null;
                return err == Errno.EINTR ? Errno.ERESTARTSYS : Errno.EINTR;
            }
        }
    }

    // Go: acquireWatcher.
    private bool AcquireWatcher(CancellationTokenSource? expected, out IWatchClient? wc, out CancellationTokenSource? wcts)
    {
        lock (ClientMu)
        {
            if (_quiesced || _watcher is null || (expected is not null && !ReferenceEquals(_watchCts, expected)))
            {
                wc = null;
                wcts = null;
                return false;
            }
            wc = _watcher;
            wcts = _watchCts;
            _inFlight++;
            return true;
        }
    }

    // Go: releaseInFlight.
    internal void ReleaseInFlight()
    {
        lock (ClientMu)
        {
            _inFlight--;
            if (_inFlight == 0 && _inFlightZero is not null)
            {
                _inFlightZero.Set();
                _inFlightZero = null;
            }
        }
    }

    // Go: maxChunkSize.
    internal long MaxChunkSize()
    {
        long n;
        lock (ClientMu)
        {
            n = _maxChunk;
        }
        return n > 0 ? n : Rpcfs.DefaultChunkSize;
    }

    // Go: signalWatchReconcile.
    private void SignalWatchReconcile()
    {
        Notification? ch;
        lock (ClientMu)
        {
            ch = _watchNotify;
        }
        ch?.Notify();
    }

    // Go: watchLoop. The cancellation of cts ends the loop.
    private void WatchLoop(CancellationTokenSource cts, Notification notify, ManualResetEventSlim done)
    {
        try
        {
            var cancel = new Notification();
            using CancellationTokenRegistration reg = cts.Token.Register(cancel.Notify);
            while (true)
            {
                if (Notification.ReceiveAny(cancel, notify, -1) == 0 || cts.IsCancellationRequested)
                {
                    return;
                }
                ReconcileWatches(cts);
            }
        }
        catch (ObjectDisposedException)
        {
        }
        finally
        {
            done.Set();
        }
    }

    private static CancellationTokenSource CallTimeout(CancellationTokenSource wcts)
    {
        CancellationTokenSource call = CancellationTokenSource.CreateLinkedTokenSource(wcts.Token);
        call.CancelAfter(TimeSpan.FromSeconds(5));
        return call;
    }

    // Go: reconcileWatches.
    private void ReconcileWatches(CancellationTokenSource wcts)
    {
        lock (_watchOpMu)
        {
            while (true)
            {
                if (wcts.IsCancellationRequested)
                {
                    return;
                }
                var toUnwatch = new List<string>();
                var toWatch = new List<string>();
                lock (_watchMu)
                {
                    if (_watchClosed)
                    {
                        return;
                    }
                    var desired = new HashSet<string>(_watched.Values);
                    foreach (string rel in _watchSynced)
                    {
                        if (!desired.Contains(rel))
                        {
                            toUnwatch.Add(rel);
                        }
                    }
                    foreach (string rel in desired)
                    {
                        if (!_watchSynced.Contains(rel))
                        {
                            toWatch.Add(rel);
                        }
                    }
                }
                if (toUnwatch.Count == 0 && toWatch.Count == 0)
                {
                    return;
                }
                foreach (string rel in toUnwatch)
                {
                    if (wcts.IsCancellationRequested || !AcquireWatcher(wcts, out IWatchClient? wc, out _))
                    {
                        return;
                    }
                    using (CancellationTokenSource call = CallTimeout(wcts))
                    {
                        _ = wc!.Unwatch(call.Token, rel);
                    }
                    lock (_watchMu)
                    {
                        _watchSynced.Remove(rel);
                    }
                    ReleaseInFlight();
                }
                foreach (string rel in toWatch)
                {
                    if (wcts.IsCancellationRequested || !AcquireWatcher(wcts, out IWatchClient? wc, out _))
                    {
                        return;
                    }
                    Errno err;
                    using (CancellationTokenSource call = CallTimeout(wcts))
                    {
                        err = wc!.Watch(call.Token, rel);
                    }
                    lock (_watchMu)
                    {
                        if (err == Errno.NOERRNO)
                        {
                            _watchSynced.Add(rel);
                        }
                        else if (!wcts.IsCancellationRequested)
                        {
                            // Avoid spinning on a permanently rejected or missing watch path.
                            var drop = new List<RpcfsDentry>();
                            foreach ((RpcfsDentry d, string wRel) in _watched)
                            {
                                if (wRel == rel)
                                {
                                    drop.Add(d);
                                }
                            }
                            foreach (RpcfsDentry d in drop)
                            {
                                _watched.Remove(d);
                            }
                        }
                    }
                    ReleaseInFlight();
                }
            }
        }
    }

    // Go: unwatchDentry.
    internal void UnwatchDentry(RpcfsDentry d)
    {
        bool ok;
        bool closed;
        lock (_watchMu)
        {
            ok = _watched.Remove(d);
            closed = _watchClosed;
        }
        if (ok && !closed)
        {
            SignalWatchReconcile();
        }
    }

    // Go: unwatchDentries.
    internal void UnwatchDentries(List<RpcfsDentry>? list)
    {
        if (list is null || list.Count == 0)
        {
            return;
        }
        bool changed = false;
        bool closed;
        lock (_watchMu)
        {
            closed = _watchClosed;
            foreach (RpcfsDentry d in list)
            {
                if (_watched.Remove(d))
                {
                    changed = true;
                }
            }
        }
        if (changed && !closed)
        {
            SignalWatchReconcile();
        }
    }

    // Go: rebaseWatchedPaths.
    internal void RebaseWatchedPaths(string oldRel, string newRel)
    {
        if (oldRel == newRel)
        {
            return;
        }
        string prefix = oldRel + "/";
        bool changed = false;
        bool closed;
        lock (_watchMu)
        {
            closed = _watchClosed;
            if (!closed && _watched.Count > 0)
            {
                List<(RpcfsDentry, string)>? updates = null;
                foreach ((RpcfsDentry d, string rel) in _watched)
                {
                    if (rel == oldRel)
                    {
                        (updates ??= []).Add((d, newRel));
                    }
                    else if (rel.StartsWith(prefix, StringComparison.Ordinal))
                    {
                        (updates ??= []).Add((d, newRel + rel[oldRel.Length..]));
                    }
                }
                if (updates is not null)
                {
                    foreach ((RpcfsDentry d, string rel) in updates)
                    {
                        _watched[d] = rel;
                    }
                    changed = true;
                }
            }
        }
        if (changed && !closed)
        {
            SignalWatchReconcile();
        }
    }

    // Go: deliverNotify.
    internal void DeliverNotify(NotifyEvent ev)
    {
        lock (ClientMu)
        {
            if (_quiesced || _watcher is null)
            {
                return;
            }
            _inFlight++;
        }
        try
        {
            string rel = Rpcfs.CleanNotifyPath(ev.Path ?? "");
            List<RpcfsDentry>? targets = null;
            lock (_watchMu)
            {
                if (!_watchClosed)
                {
                    foreach ((RpcfsDentry d, string wRel) in _watched)
                    {
                        if (wRel == rel && d.TryIncRef())
                        {
                            (targets ??= []).Add(d);
                        }
                    }
                }
            }
            if (targets is null)
            {
                return;
            }
            IContext ctx = Context.Background();
            bool unlinked = string.IsNullOrEmpty(ev.Name) && (ev.Mask & Linux.IN_DELETE_SELF) != 0;
            byte[] name = Rpcfs.ToBytes(ev.Name ?? "");
            foreach (RpcfsDentry d in targets)
            {
                bool dead;
                AncestryMu.RLock();
                dead = d.Dead;
                AncestryMu.RUnlock();
                if (!dead)
                {
                    d.WatchesSet.Notify(ctx, name, ev.Mask, ev.Cookie, EventType.InodeEvent, unlinked);
                }
                d.DecRef(ctx);
            }
        }
        finally
        {
            ReleaseInFlight();
        }
    }

    // Go: isReadOnly.
    internal bool IsReadOnly(Mount? mnt)
    {
        if (ReadOnly || (mnt is not null && mnt.ReadOnly()))
        {
            return true;
        }
        lock (ClientMu)
        {
            return _clientReadOnly;
        }
    }

    /// <summary>The mount source for /proc/mounts (Go: MountSource).</summary>
    public string MountSource()
    {
        string label;
        lock (ClientMu)
        {
            label = Label;
        }
        return label.Length != 0 ? "rpcfs:" + label : "rpcfs";
    }

    // Go: detachSubtreeLocked. Mu is held; AncestryMu is not.
    internal void DetachSubtreeLocked(RpcfsDentry? d, ref List<RpcfsDentry>? outList)
    {
        if (d is null)
        {
            return;
        }
        outList ??= [];
        int start = outList.Count;
        Collect(d, outList);
        outList.Add(d);
        AncestryMu.Lock();
        for (int i = start; i < outList.Count; i++)
        {
            outList[i].Dead = true;
        }
        AncestryMu.Unlock();

        static void Collect(RpcfsDentry cur, List<RpcfsDentry> outList)
        {
            if (cur.Children is not null)
            {
                foreach (RpcfsDentry child in cur.Children.Values)
                {
                    Collect(child, outList);
                    outList.Add(child);
                }
            }
            cur.Children = null;
        }
    }

    // Go: isAncestorLocked. AncestryMu is held.
    internal static bool IsAncestorLocked(RpcfsDentry anc, RpcfsDentry? desc)
    {
        for (RpcfsDentry? cur = desc; cur is not null; cur = cur.Parent)
        {
            if (ReferenceEquals(cur, anc))
            {
                return true;
            }
        }
        return false;
    }

    public void Release(IContext ctx)
    {
        lock (_watchMu)
        {
            _watchClosed = true;
            _watched.Clear();
        }
        DetachClient();

        List<RpcfsDentry>? toDecRef = null;
        RpcfsDentry? root;
        lock (Mu)
        {
            root = Root;
            Root = null;
            if (root is not null)
            {
                if (root.Children is not null)
                {
                    foreach (RpcfsDentry child in root.Children.Values)
                    {
                        DetachSubtreeLocked(child, ref toDecRef);
                    }
                }
                root.Children = null;
            }
        }
        if (toDecRef is not null)
        {
            foreach (RpcfsDentry child in toDecRef)
            {
                child.DecRef(ctx);
            }
        }
        root?.DecRef(ctx);
        Vfsfs.VirtualFilesystem().PutAnonBlockDevMinor(DevMinor);
    }

    public Errno Sync(IContext ctx) => Errno.NOERRNO;

    public Errno DrainDentryCache(IContext ctx) => Errno.NOERRNO;

    public string MountOptions() => "";

    // Go: newDentry.
    internal RpcfsDentry NewDentry(RpcfsDentry? parent, string name, in Entry e)
    {
        string rel = ".";
        if (parent is not null)
        {
            rel = Rpcfs.JoinRel(parent.Path(), name);
        }
        ulong ino = e.Ino;
        if (ino == 0)
        {
            ino = Rpcfs.SynthIno(rel);
        }
        var d = new RpcfsDentry(this, parent, name);
        d.Mode = e.Mode;
        d.Uid = e.UID;
        d.Gid = e.GID;
        d.Ino = ino;
        return d;
    }

    // Go: statxFor.
    internal Statx StatxFor(in Entry e, string rel)
    {
        ulong ino = e.Ino;
        if (ino == 0)
        {
            ino = Rpcfs.SynthIno(rel);
        }
        uint nlink = e.Nlink;
        if (nlink == 0)
        {
            nlink = (e.Mode & Linux.S_IFMT) == Linux.S_IFDIR ? 2u : 1u;
        }
        long size = Math.Max(e.Size, 0);
        return new Statx
        {
            Mask = Linux.STATX_BASIC_STATS,
            Blksize = 4096,
            Nlink = nlink,
            UID = e.UID,
            GID = e.GID,
            Mode = (ushort)e.Mode,
            Ino = ino,
            Size = (ulong)size,
            Blocks = (ulong)((size + 511) / 512),
            Atime = Linux.NsecToStatxTimestamp(e.AtimeNS),
            Mtime = Linux.NsecToStatxTimestamp(e.MtimeNS),
            Ctime = Linux.NsecToStatxTimestamp(e.CtimeNS),
            DevMajor = Linux.UNNAMED_MAJOR,
            DevMinor = DevMinor,
        };
    }

    // Go: the admission half of dentry.AdmitInotifyWatch.
    internal Errno AdmitWatch(RpcfsDentry d)
    {
        string rel = d.Path();
        lock (_watchOpMu)
        {
            lock (_watchMu)
            {
                if (_watchClosed)
                {
                    return Errno.NOERRNO;
                }
                if (_watchSynced.Contains(rel))
                {
                    _watched[d] = rel;
                    return Errno.NOERRNO;
                }
            }
            if (!AcquireWatcher(null, out IWatchClient? wc, out CancellationTokenSource? wcts))
            {
                lock (_watchMu)
                {
                    if (!_watchClosed)
                    {
                        _watched[d] = rel;
                    }
                }
                return Errno.NOERRNO;
            }
            Errno err;
            using (CancellationTokenSource call = CallTimeout(wcts!))
            {
                err = wc!.Watch(call.Token, rel);
            }
            ReleaseInFlight();
            if (err != Errno.NOERRNO)
            {
                return err == Errno.ENOSPC ? Errno.ENOSPC : Errno.NOERRNO;
            }
            lock (_watchMu)
            {
                if (!_watchClosed)
                {
                    _watchSynced.Add(rel);
                    _watched[d] = rel;
                }
            }
            return Errno.NOERRNO;
        }
    }

    // Go: the tracking half of dentry.Watches.
    internal void TrackWatches(RpcfsDentry d)
    {
        string rel = d.Path();
        bool tracked;
        bool closed;
        lock (_watchMu)
        {
            tracked = _watched.ContainsKey(d);
            closed = _watchClosed;
            if (!tracked && !closed)
            {
                _watched[d] = rel;
            }
        }
        if (!tracked && !closed)
        {
            SignalWatchReconcile();
        }
    }
}

/// <summary>A cached name in the rpcfs tree (Go: dentry).</summary>
internal sealed partial class RpcfsDentry : IDentryImpl, IInotifyWatchAdmitter, ILandlockSlot
{
    public readonly VfsDentry Vfsd = new();
    private long _refs;
    public readonly RpcfsFilesystem Fs;

    // Protected by Fs.AncestryMu (writers hold both Fs.Mu and Fs.AncestryMu).
    public RpcfsDentry? Parent;
    public string Name;
    public bool Dead;

    // Protected by Fs.Mu.
    public Dictionary<string, RpcfsDentry>? Children;

    private uint _mode;
    private uint _uid;
    private uint _gid;
    private ulong _ino;
    public readonly Watches WatchesSet = new();
    public readonly FileLocks Locks = new();
    private LandlockFileSlot _landlock;

    public RpcfsDentry(RpcfsFilesystem fs, RpcfsDentry? parent, string name)
    {
        Fs = fs;
        Parent = parent;
        Name = name;
        Vfsd.Init(this);
    }

    public uint Mode { get => Volatile.Read(ref _mode); set => Volatile.Write(ref _mode, value); }

    public uint Uid { get => Volatile.Read(ref _uid); set => Volatile.Write(ref _uid, value); }

    public uint Gid { get => Volatile.Read(ref _gid); set => Volatile.Write(ref _gid, value); }

    public ulong Ino { get => Volatile.Read(ref _ino); set => Volatile.Write(ref _ino, value); }

    public long Refs => Volatile.Read(ref _refs);

    public void SetRefs(long n) => Volatile.Write(ref _refs, n);

    // Go: updateAttr.
    public void UpdateAttr(in Entry e)
    {
        Mode = e.Mode;
        Uid = e.UID;
        Gid = e.GID;
        if (e.Ino != 0)
        {
            Ino = e.Ino;
        }
    }

    // The attributes of the dentry as an Entry (Go's Entry{Mode, UID, GID, Ino}).
    public Entry Snapshot() => new() { Mode = Mode, UID = Uid, GID = Gid, Ino = Ino };

    // Go: checkPermissions.
    public Errno CheckPermissions(Credentials creds, AccessTypes ats) =>
        VfsPkg.GenericCheckPermissions(creds, ats, new FileMode((ushort)Mode), null, new KUID(Uid), new KGID(Gid));

    public void IncRef() => Interlocked.Increment(ref _refs);

    public bool TryIncRef()
    {
        while (true)
        {
            long r = Volatile.Read(ref _refs);
            if (r <= 0)
            {
                return false;
            }
            if (Interlocked.CompareExchange(ref _refs, r + 1, r) == r)
            {
                return true;
            }
        }
    }

    public void DecRef(IContext ctx)
    {
        if (Interlocked.Decrement(ref _refs) == 0)
        {
            Fs.UnwatchDentry(this);
            WatchesSet.HandleDeletion(ctx);
        }
    }

    public void InotifyWithParent(IContext ctx, uint events, uint cookie, EventType et)
    {
        if (IsDir())
        {
            events |= Linux.IN_ISDIR;
        }
        RpcfsDentry? parent;
        string name;
        bool dead;
        Fs.AncestryMu.RLock();
        parent = Parent;
        name = Name;
        dead = Dead;
        Fs.AncestryMu.RUnlock();
        if (parent is not null && name.Length != 0)
        {
            parent.WatchesSet.Notify(ctx, Rpcfs.ToBytes(name), events, cookie, et, dead);
        }
        WatchesSet.Notify(ctx, default, events, cookie, et, dead);
    }

    /// <summary>
    /// Registers a host watch before inotify_add_watch(2) returns, so the
    /// host peer captures its baseline first (Go: AdmitInotifyWatch).
    /// </summary>
    public Errno AdmitInotifyWatch() => Fs.AdmitWatch(this);

    public Watches? Watches()
    {
        if (Refs > 0)
        {
            Fs.TrackWatches(this);
        }
        return WatchesSet;
    }

    public void OnZeroWatches(IContext ctx)
    {
        if (WatchesSet.Size() != 0)
        {
            return;
        }
        Fs.UnwatchDentry(this);
    }

    public bool IsDir() => (Mode & Linux.S_IFMT) == Linux.S_IFDIR;

    public bool IsSymlink() => (Mode & Linux.S_IFMT) == Linux.S_IFLNK;

    // Go: path.
    public string Path()
    {
        Fs.AncestryMu.RLock();
        try
        {
            if (Parent is null)
            {
                return ".";
            }
            var parts = new List<string>();
            for (RpcfsDentry? cur = this; cur is not null && cur.Parent is not null; cur = cur.Parent)
            {
                parts.Add(cur.Name);
            }
            parts.Reverse();
            return string.Join('/', parts);
        }
        finally
        {
            Fs.AncestryMu.RUnlock();
        }
    }

    public ILandlockSlot? LandlockSlot() => this;

    public LandlockObject? LandlockLookup() => _landlock.Lookup();

    public void LandlockStoreLocked(LandlockObject obj) => _landlock.Store(obj);

    public void LandlockRemoveLocked(LandlockObject obj) => _landlock.Remove(obj);
}
