// Port of the rpcfs half of pkg/gvx/control_mount.go: the rpcfs mount
// registry (rpcMountEntry, closeRPCMounts, the rpcfs rows of mount.list),
// the stream rpcfs client that carries rpcfs.req, rpcfs.resp, and
// rpcfs.notify events over a mount.serve stream, and handleMountServe.
//
// rpcfs names are Latin-1 strings that hold guest bytes; the wire carries
// JSON strings, so the client converts at the boundary (Go's encoding/json
// replaces invalid UTF-8 with U+FFFD the same way).
//
// The checkpoint quiescers and detachRPCMountsForStop are in Checkpoint.cs.
// The local client that reattaches a restored mount to a host path is in
// RpcfsLocal.cs.

using System.Text;
using Gvx.Errors;
using Gvx.GvxControl;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using GvxStream = Gvx.GvxControl.Stream;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using Linux = Gvx.Abi.Linux;
using RpcfsClient = Gvx.Sentry.Fsimpl.Rpcfs.IClient;
using RpcfsEntry = Gvx.Sentry.Fsimpl.Rpcfs.Entry;
using RpcfsHandle = Gvx.Sentry.Fsimpl.Rpcfs.Handle;
using RpcfsNotify = Gvx.Sentry.Fsimpl.Rpcfs.NotifyEvent;
using RpcfsPkg = Gvx.Sentry.Fsimpl.Rpcfs.Rpcfs;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Sdk;

// Go: rpcMountEntry.
internal sealed class RpcMountEntry
{
    public string Target = "";
    public string Label = "";
    public bool ReadOnly;
    public bool BackingReadOnly;
    public bool ClientReadOnly;
    public bool SingleFile;
    public bool Detached;
    public int CheckpointClosing;
    public RpcfsHandle? Handle;
    public GvxStream? Stream;
    public Action? Cancel;
    public RpcfsClient? Client;
}

public sealed partial class Sandbox
{
    private readonly Lock _rpcMountsMu = new();
    private readonly Dictionary<string, RpcMountEntry> _rpcMounts = [];

    // A cancel function of a mount.serve stream. Go's context.CancelFunc may
    // run any number of times; the serve handler disposes its source when
    // it returns, and closeRPCMounts may cancel after detachRPCMountsForStop
    // did.
    private static Action CancelOf(CancellationTokenSource cts) => () =>
    {
        try
        {
            cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
    };

    // Go: closeRPCMounts.
    private void CloseRPCMounts()
    {
        List<RpcMountEntry> entries;
        lock (_rpcMountsMu)
        {
            entries = [.. _rpcMounts.Values];
            foreach (RpcMountEntry e in entries)
            {
                Volatile.Write(ref e.CheckpointClosing, 1);
            }
            _rpcMounts.Clear();
        }
        foreach (RpcMountEntry e in entries)
        {
            e.Handle?.DetachClient();
            e.Cancel?.Invoke();
            _ = e.Client?.Close();
        }
    }

    // The rpcfs rows of Go's listMountInfos.
    private void AppendRPCMountInfos(List<MountInfo> out_)
    {
        lock (_rpcMountsMu)
        {
            foreach (RpcMountEntry rm in _rpcMounts.Values)
            {
                out_.Add(new MountInfo
                {
                    Target = rm.Target,
                    Type = RpcfsPkg.Name,
                    Source = rm.Label.Length != 0 ? rm.Label : "client-proxy",
                    ReadOnly = rm.ReadOnly,
                    Mutable = !rm.BackingReadOnly && !rm.ClientReadOnly,
                });
            }
        }
    }

    // The rpcfs half of Go's handleMountRemount.
    private void SetRPCMountReadOnly(string target, bool readOnly)
    {
        lock (_rpcMountsMu)
        {
            if (_rpcMounts.TryGetValue(target, out RpcMountEntry? rm))
            {
                rm.ReadOnly = readOnly;
            }
        }
    }

    // The rpcfs half of Go's handleMountRemove.
    private void RemoveRPCMount(string target)
    {
        RpcMountEntry? rm;
        lock (_rpcMountsMu)
        {
            _rpcMounts.Remove(target, out rm);
        }
        if (rm is null)
        {
            return;
        }
        if (rm.Handle is not null)
        {
            rm.Handle.MarkUnmounted();
            rm.Handle.DetachClient();
        }
        rm.Cancel?.Invoke();
        _ = rm.Client?.Close();
    }

    // Go: handleMountServe.
    private void HandleMountServe(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        MountServeRequest req = DecodeParams<MountServeRequest>(raw);
        string target = GoText.TrimSpace(req.Target);
        try
        {
            GvxSdk.ValidateGuestPath(target);
        }
        catch (GvxException e)
        {
            throw ControlErrors.New(ErrorCode.InvalidArgument, e.Message);
        }
        _ = ActiveKernelChecked(ctx);

        bool opLocked = true;
        bool mountLocked = false;
        _opMu.RLock();
        using var serveCts = CancellationTokenSource.CreateLinkedTokenSource(ctx);
        StreamRPCFSClient? rpcClient = null;
        KernelT k;
        VirtualDentry root = default;
        MountNamespace? mntns = null;
        IContext? sctx = null;
        RpcMountEntry entry;
        try
        {
            _mountOpMu.Enter();
            mountLocked = true;
            (k, _) = ActiveKernelNowChecked();
            bool dupStatic;
            lock (_mu)
            {
                dupStatic = MountTargetExistsLocked(target);
            }
            if (dupStatic)
            {
                throw ControlErrors.New(ErrorCode.AlreadyExists, $"mount target {GoText.Quote(target)} already exists");
            }
            RpcMountEntry? existing;
            lock (_rpcMountsMu)
            {
                _rpcMounts.TryGetValue(target, out existing);
                if (existing is not null && !existing.Detached)
                {
                    throw ControlErrors.New(ErrorCode.AlreadyExists, $"mount target {GoText.Quote(target)} already exists");
                }
            }

            rpcClient = new StreamRPCFSClient(serveCts.Token, stream);
            sctx = k.SupervisorContext();
            (root, mntns) = GuestRootChecked(sctx, k);
            entry = existing is not null
                ? ReattachRPCMount(existing, req, target, stream, serveCts, rpcClient)
                : NewRPCMount(sctx, k, root, mntns, req, target, stream, serveCts, rpcClient);
            _mountOpMu.Exit();
            mountLocked = false;
            _opMu.RUnlock();
            opLocked = false;

            ServeUntilDone(k, sctx, root, mntns, target, entry, req, serveCts);
        }
        finally
        {
            if (mountLocked)
            {
                _mountOpMu.Exit();
            }
            if (opLocked)
            {
                _opMu.RUnlock();
            }
            if (sctx is not null)
            {
                root.DecRef(sctx);
                mntns!.DecRef(sctx);
            }
            serveCts.Cancel();
            _ = rpcClient?.Close();
        }
    }

    // The reconnect branch of Go's handleMountServe: a restored detached
    // rpcfs mount takes the client in place, so guest files work again.
    private RpcMountEntry ReattachRPCMount(RpcMountEntry existing, MountServeRequest req, string target, GvxStream stream, CancellationTokenSource serveCts, StreamRPCFSClient rpcClient)
    {
        if (existing.SingleFile != req.SingleFile)
        {
            throw ControlErrors.New(ErrorCode.InvalidArgument, $"restored rpcfs mount {GoText.Quote(target)} single_file={B(existing.SingleFile)} does not match client single_file={B(req.SingleFile)}");
        }
        if (!req.ReadOnly && existing.BackingReadOnly)
        {
            throw ControlErrors.New(ErrorCode.LockdownDenied, $"restored rpcfs mount {GoText.Quote(target)} is read-only and cannot be served read-write");
        }
        Errno aerr = existing.Handle!.AttachClient(rpcClient, req.ReadOnly, req.Label);
        if (aerr != Errno.NOERRNO)
        {
            throw ControlErrors.New(ErrorCode.Internal, $"reattach rpcfs at {GoText.Quote(target)}: {aerr.Message()}");
        }
        string prevLabel = existing.Label;
        bool prevReadOnly = existing.ReadOnly;
        bool prevClientReadOnly = existing.ClientReadOnly;
        lock (_rpcMountsMu)
        {
            existing.Detached = false;
            existing.ClientReadOnly = req.ReadOnly;
            existing.ReadOnly = existing.ReadOnly || existing.BackingReadOnly || req.ReadOnly;
            if (req.Label.Length != 0)
            {
                existing.Label = req.Label;
            }
            existing.Stream = stream;
            existing.Cancel = CancelOf(serveCts);
            existing.Client = rpcClient;
            Volatile.Write(ref existing.CheckpointClosing, 0);
        }
        try
        {
            stream.SendResponse(new MountServeResponse { Target = target });
        }
        catch
        {
            existing.Handle.DetachClient();
            lock (_rpcMountsMu)
            {
                if (_rpcMounts.TryGetValue(target, out RpcMountEntry? cur) && ReferenceEquals(cur, existing))
                {
                    existing.Detached = true;
                    existing.Label = prevLabel;
                    existing.ReadOnly = prevReadOnly;
                    existing.ClientReadOnly = prevClientReadOnly;
                    existing.Stream = null;
                    existing.Cancel = null;
                    existing.Client = null;
                }
            }
            throw;
        }
        return existing;

        static string B(bool b) => b ? "true" : "false";
    }

    // The new-mount branch of Go's handleMountServe.
    private RpcMountEntry NewRPCMount(IContext sctx, KernelT k, VirtualDentry root, MountNamespace mntns, MountServeRequest req, string target, GvxStream stream, CancellationTokenSource serveCts, StreamRPCFSClient rpcClient)
    {
        IContext sctxWithRoot = WithGuestVFS(sctx, root, mntns);
        Credentials creds = Credentials.NewRootCredentials(k.RootUserNamespace()!);
        VirtualFilesystem vfsObj = k.VFS();
        if (req.SingleFile)
        {
            EnsureFileOrThrow(sctxWithRoot, vfsObj, creds, root, target, "create rpcfs mount file");
        }
        else
        {
            EnsureDirOrThrow(sctxWithRoot, vfsObj, creds, root, target, 0x1ED /* 0755 */, "create rpcfs mount point");
        }
        Errno err = RpcfsPkg.NewFilesystemWithOptions(sctxWithRoot, vfsObj, rpcClient, new Gvx.Sentry.Fsimpl.Rpcfs.Options
        {
            Target = target,
            Label = req.Label,
            ReadOnly = req.ReadOnly,
            SingleFile = req.SingleFile,
        }, out VfsFilesystem? fs, out Dentry? rootD);
        if (err != Errno.NOERRNO)
        {
            throw ControlErrors.New(ErrorCode.Internal, $"init rpcfs at {GoText.Quote(target)}: {err.Message()}");
        }
        RpcfsHandle? handle = RpcfsHandle.Of(fs);
        Gvx.Sentry.Vfs.Mount mnt = vfsObj.NewDisconnectedMount(fs!, rootD, new MountOptions { ReadOnly = req.ReadOnly });
        fs!.DecRef(sctxWithRoot);
        rootD!.DecRef(sctxWithRoot);
        PathOperation pop = GvxSdk.Pop(root, target);
        err = vfsObj.ConnectMountAt(sctxWithRoot, creds, mnt, ref pop);
        if (err != Errno.NOERRNO)
        {
            mnt.DecRef(sctxWithRoot);
            throw ControlErrors.New(ErrorCode.Internal, $"connect rpcfs mount at {GoText.Quote(target)}: {err.Message()}");
        }
        mnt.DecRef(sctxWithRoot);

        var entry = new RpcMountEntry
        {
            Target = target,
            Label = req.Label,
            ReadOnly = req.ReadOnly,
            BackingReadOnly = req.ReadOnly,
            SingleFile = req.SingleFile,
            Handle = handle,
            Stream = stream,
            Cancel = CancelOf(serveCts),
            Client = rpcClient,
        };
        lock (_rpcMountsMu)
        {
            _rpcMounts[target] = entry;
        }
        try
        {
            stream.SendResponse(new MountServeResponse { Target = target });
        }
        catch
        {
            lock (_rpcMountsMu)
            {
                if (_rpcMounts.TryGetValue(target, out RpcMountEntry? cur) && ReferenceEquals(cur, entry))
                {
                    _rpcMounts.Remove(target);
                }
            }
            handle?.MarkUnmounted();
            PathOperation umPop = GvxSdk.Pop(root, target);
            _ = vfsObj.UmountAt(sctxWithRoot, creds, ref umPop, new UmountOptions { Flags = (uint)Linux.MNT_DETACH });
            throw;
        }
        return entry;
    }

    // The tail of Go's handleMountServe: holds the mount until the client
    // disconnects, the sandbox exits, or mount.remove cancels the serve.
    private void ServeUntilDone(KernelT k, IContext sctx, VirtualDentry root, MountNamespace mntns, string target, RpcMountEntry entry, MountServeRequest req, CancellationTokenSource serveCts)
    {
        EmitEvent("mount", "serve", new Dictionary<string, string>
        {
            ["target"] = target,
            ["label"] = req.Label,
            ["read_only"] = req.ReadOnly ? "true" : "false",
        });

        bool sandboxExited = false;
        try
        {
            System.Threading.Tasks.Task.WaitAny([_runDone.Task], serveCts.Token);
            sandboxExited = true;
        }
        catch (OperationCanceledException)
        {
        }
        // Go's select may take either ready case; the port prefers the
        // cancellation that ended the wait.
        if (sandboxExited || Volatile.Read(ref entry.CheckpointClosing) != 0)
        {
            if (sandboxExited)
            {
                lock (_rpcMountsMu)
                {
                    if (_rpcMounts.TryGetValue(target, out RpcMountEntry? cur) && ReferenceEquals(cur, entry))
                    {
                        _rpcMounts.Remove(target);
                    }
                }
            }
            return;
        }

        // Lock order: _opMu, _mountOpMu, _mu, _rpcMountsMu. Keep the entry
        // registered until UmountAt finishes, so a concurrent mount.add
        // cannot see a half-unmounted rpcfs or clobber a replacement.
        bool stillMounted;
        bool active;
        _opMu.RLock();
        try
        {
            lock (_mountOpMu)
            {
                if (Volatile.Read(ref entry.CheckpointClosing) != 0)
                {
                    return;
                }
                lock (_mu)
                {
                    active = ReferenceEquals(_activeKernel, k);
                }
                lock (_rpcMountsMu)
                {
                    stillMounted = _rpcMounts.TryGetValue(target, out RpcMountEntry? cur) && ReferenceEquals(cur, entry);
                }
                if (stillMounted && active)
                {
                    IContext sctxWithRoot = WithGuestVFS(sctx, root, mntns);
                    Credentials creds = Credentials.NewRootCredentials(k.RootUserNamespace()!);
                    PathOperation umPop = GvxSdk.Pop(root, target);
                    _ = k.VFS().UmountAt(sctxWithRoot, creds, ref umPop, new UmountOptions { Flags = (uint)Linux.MNT_DETACH });
                }
                if (entry.Handle is not null)
                {
                    if (stillMounted)
                    {
                        entry.Handle.MarkUnmounted();
                    }
                    entry.Handle.DetachClient();
                }
                lock (_rpcMountsMu)
                {
                    if (_rpcMounts.TryGetValue(target, out RpcMountEntry? cur) && ReferenceEquals(cur, entry))
                    {
                        _rpcMounts.Remove(target);
                    }
                }
            }
        }
        finally
        {
            _opMu.RUnlock();
        }
        if (stillMounted && active)
        {
            EmitEvent("mount", "remove", new Dictionary<string, string> { ["target"] = target, ["reason"] = "client_disconnected" });
        }
    }
}

/// <summary>
/// An rpcfs client that carries the filesystem RPCs as rpcfs.req events on
/// a mount.serve stream and reads rpcfs.resp and rpcfs.notify events (Go:
/// streamRPCFSClient).
/// </summary>
internal sealed class StreamRPCFSClient : RpcfsClient, Gvx.Sentry.Fsimpl.Rpcfs.IChunkSizer, Gvx.Sentry.Fsimpl.Rpcfs.IWatchClient
{
    private const int MaxReaddirPages = 4096;
    private const int MaxReaddirEntries = 1 << 20;

    private readonly CancellationTokenSource _cts;
    private readonly GvxStream _stream;
    private long _nextID;
    private readonly Lock _mu = new();
    private readonly Dictionary<ulong, TaskCompletionSource<RPCFSResponse?>> _pending = [];
    private Action<RpcfsNotify>? _notifyHandler;
    private bool _closed;

    public StreamRPCFSClient(CancellationToken parent, GvxStream stream)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(parent);
        _stream = stream;
        var t = new Thread(RecvLoop) { IsBackground = true, Name = "gvx-rpcfs-recv" };
        t.Start();
    }

    // Wire strings are Go strings sent as JSON; rpcfs names hold one byte per char.
    private static string ToWire(string latin1) => Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(latin1));

    private static string FromWire(string? s) => s is null ? "" : Encoding.Latin1.GetString(Encoding.UTF8.GetBytes(s));

    private static RpcfsEntry EntryOf(RPCFSEntry e) => new()
    {
        Name = FromWire(e.Name),
        Ino = e.Ino,
        Mode = e.Mode,
        Size = e.Size,
        Nlink = e.Nlink,
        UID = e.UID,
        GID = e.GID,
        AtimeNS = e.AtimeNS,
        MtimeNS = e.MtimeNS,
        CtimeNS = e.CtimeNS,
        LinkTarget = FromWire(e.LinkTarget),
    };

    public long MaxChunkBytes()
    {
        long maxFrame = _stream.MaxFrameBytes;
        if (maxFrame <= 0)
        {
            maxFrame = ControlProtocol.DefaultMaxFrameBytes;
        }
        long overhead = Math.Min(4096, maxFrame / 4);
        long chunk = (maxFrame - overhead) * 3 / 4;
        if (chunk < 512)
        {
            return 512;
        }
        return chunk > 1 << 20 ? 1 << 20 : chunk;
    }

    public void SetNotifyHandler(Action<RpcfsNotify>? fn)
    {
        lock (_mu)
        {
            _notifyHandler = fn;
        }
    }

    // Go: recvLoop.
    private void RecvLoop()
    {
        try
        {
            while (true)
            {
                EventEnvelope? ev;
                try
                {
                    ev = _stream.RecvEvent(_cts.Token);
                }
                catch (Exception e) when (e is Gvx.Runsc.RunscException or IOException or OperationCanceledException or ObjectDisposedException)
                {
                    return;
                }
                if (ev is null)
                {
                    return;
                }
                switch (ev.Type)
                {
                    case "rpcfs.resp":
                    {
                        var resp = new RPCFSResponse();
                        if (ControlJson.Unmarshal(ev.Data ?? "null"u8.ToArray(), resp) is not null)
                        {
                            continue;
                        }
                        TaskCompletionSource<RPCFSResponse?>? ch;
                        lock (_mu)
                        {
                            _pending.Remove(resp.ID, out ch);
                        }
                        ch?.TrySetResult(resp);
                        break;
                    }
                    case "rpcfs.notify":
                    {
                        var nev = new RPCFSNotifyEvent();
                        if (ControlJson.Unmarshal(ev.Data ?? "null"u8.ToArray(), nev) is not null)
                        {
                            continue;
                        }
                        Action<RpcfsNotify>? handler;
                        lock (_mu)
                        {
                            handler = _notifyHandler;
                        }
                        handler?.Invoke(new RpcfsNotify { Path = FromWire(nev.Path), Name = FromWire(nev.Name), Mask = nev.Mask, Cookie = nev.Cookie });
                        break;
                    }
                }
            }
        }
        finally
        {
            _ = Close();
        }
    }

    public Errno Close()
    {
        List<TaskCompletionSource<RPCFSResponse?>> pending;
        lock (_mu)
        {
            if (_closed)
            {
                return Errno.NOERRNO;
            }
            _closed = true;
            _notifyHandler = null;
            pending = [.. _pending.Values];
            _pending.Clear();
        }
        foreach (TaskCompletionSource<RPCFSResponse?> ch in pending)
        {
            ch.TrySetResult(null);
        }
        try
        {
            _cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
        return Errno.NOERRNO;
    }

    // Go: errnoToLinuxErr.
    private static Errno ErrnoToLinuxErr(long errno) => errno switch
    {
        0 => Errno.NOERRNO,
        LinuxWire.ENOENT => Errno.ENOENT,
        LinuxWire.EEXIST => Errno.EEXIST,
        LinuxWire.EACCES => Errno.EACCES,
        LinuxWire.EPERM => Errno.EPERM,
        LinuxWire.EBUSY => Errno.EBUSY,
        LinuxWire.EXDEV => Errno.EXDEV,
        LinuxWire.ENOTDIR => Errno.ENOTDIR,
        LinuxWire.EISDIR => Errno.EISDIR,
        LinuxWire.ENAMETOOLONG => Errno.ENAMETOOLONG,
        LinuxWire.ENOTEMPTY => Errno.ENOTEMPTY,
        LinuxWire.ELOOP => Errno.ELOOP,
        LinuxWire.EINVAL => Errno.EINVAL,
        LinuxWire.EROFS => Errno.EROFS,
        LinuxWire.ENOSPC => Errno.ENOSPC,
        LinuxWire.EOPNOTSUPP => Errno.EOPNOTSUPP,
        _ => Errno.EIO,
    };

    // Go: roundTrip.
    private Errno RoundTrip(CancellationToken ct, RPCFSRequest req, out RPCFSResponse? resp)
    {
        resp = null;
        ulong id = (ulong)Interlocked.Increment(ref _nextID);
        req.ID = id;
        var ch = new TaskCompletionSource<RPCFSResponse?>(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_mu)
        {
            if (_closed)
            {
                return Errno.EIO;
            }
            _pending[id] = ch;
        }
        try
        {
            _stream.SendEvent(_cts.Token, "rpcfs.req", req);
        }
        catch (Exception e) when (e is Gvx.Runsc.RunscException or IOException or OperationCanceledException or ObjectDisposedException)
        {
            lock (_mu)
            {
                _pending.Remove(id);
            }
            return Errno.EIO;
        }
        bool done;
        try
        {
            using var wait = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token, ct);
            done = ch.Task.Wait(Timeout.Infinite, wait.Token);
        }
        catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException)
        {
            done = ch.Task.IsCompleted;
        }
        if (!done)
        {
            lock (_mu)
            {
                _pending.Remove(id);
            }
            return _cts.IsCancellationRequested ? Errno.EIO : Errno.EINTR;
        }
        resp = ch.Task.Result;
        if (resp is null)
        {
            return Errno.EIO;
        }
        if (resp.Errno != 0)
        {
            return ErrnoToLinuxErr(resp.Errno);
        }
        if (resp.Error.Length != 0)
        {
            return Errno.EIO;
        }
        return Errno.NOERRNO;
    }

    public Errno Stat(CancellationToken ct, string rel, out RpcfsEntry e)
    {
        e = default;
        Errno err = RoundTrip(ct, new RPCFSRequest { Op = "stat", Path = ToWire(rel) }, out RPCFSResponse? resp);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (resp!.Entry is null)
        {
            return Errno.EIO;
        }
        e = EntryOf(resp.Entry);
        return Errno.NOERRNO;
    }

    public Errno Readdir(CancellationToken ct, string rel, out List<RpcfsEntry>? entries)
    {
        entries = null;
        var out_ = new List<RpcfsEntry>();
        long offset = 0;
        for (int page = 0; page < MaxReaddirPages; page++)
        {
            Errno err = RoundTrip(ct, new RPCFSRequest { Op = "readdir", Path = ToWire(rel), Offset = offset }, out RPCFSResponse? resp);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            int n = resp!.Entries?.Count ?? 0;
            if (out_.Count + n > MaxReaddirEntries)
            {
                return Errno.EIO;
            }
            foreach (RPCFSEntry e in resp.Entries ?? [])
            {
                out_.Add(EntryOf(e));
            }
            if (!resp.HasMore)
            {
                entries = out_;
                return Errno.NOERRNO;
            }
            if (n == 0 || resp.NextOffset <= offset)
            {
                return Errno.EIO;
            }
            offset = resp.NextOffset;
        }
        return Errno.EIO;
    }

    public Errno Read(CancellationToken ct, string rel, long offset, long length, out byte[]? data)
    {
        data = null;
        Errno err = RoundTrip(ct, new RPCFSRequest { Op = "read", Path = ToWire(rel), Offset = offset, Length = length }, out RPCFSResponse? resp);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        data = resp!.Data;
        return Errno.NOERRNO;
    }

    public Errno Write(CancellationToken ct, string rel, long offset, ReadOnlyMemory<byte> data, out long written)
    {
        written = 0;
        Errno err = RoundTrip(ct, new RPCFSRequest { Op = "write", Path = ToWire(rel), Offset = offset, Data = data.ToArray() }, out RPCFSResponse? resp);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        written = resp!.Written;
        return Errno.NOERRNO;
    }

    public Errno Create(CancellationToken ct, string rel, uint mode, uint flags, out RpcfsEntry e)
    {
        e = default;
        Errno err = RoundTrip(ct, new RPCFSRequest { Op = "create", Path = ToWire(rel), Mode = mode, Flags = flags }, out RPCFSResponse? resp);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (resp!.Entry is null)
        {
            return Errno.EIO;
        }
        e = EntryOf(resp.Entry);
        return Errno.NOERRNO;
    }

    public Errno Mkdir(CancellationToken ct, string rel, uint mode) =>
        RoundTrip(ct, new RPCFSRequest { Op = "mkdir", Path = ToWire(rel), Mode = mode }, out _);

    public Errno Unlink(CancellationToken ct, string rel) =>
        RoundTrip(ct, new RPCFSRequest { Op = "unlink", Path = ToWire(rel) }, out _);

    public Errno Rmdir(CancellationToken ct, string rel) =>
        RoundTrip(ct, new RPCFSRequest { Op = "rmdir", Path = ToWire(rel) }, out _);

    public Errno Rename(CancellationToken ct, string oldRel, string newRel) =>
        RoundTrip(ct, new RPCFSRequest { Op = "rename", Path = ToWire(oldRel), NewPath = ToWire(newRel) }, out _);

    public Errno Truncate(CancellationToken ct, string rel, long size) =>
        RoundTrip(ct, new RPCFSRequest { Op = "truncate", Path = ToWire(rel), Size = size }, out _);

    public Errno Chmod(CancellationToken ct, string rel, uint mode) =>
        RoundTrip(ct, new RPCFSRequest { Op = "chmod", Path = ToWire(rel), Mode = mode }, out _);

    public Errno Utimens(CancellationToken ct, string rel, long atimeNS, long mtimeNS, bool setAtime, bool setMtime) =>
        RoundTrip(ct, new RPCFSRequest { Op = "utimens", Path = ToWire(rel), AtimeNS = atimeNS, MtimeNS = mtimeNS, SetAtime = setAtime, SetMtime = setMtime }, out _);

    public Errno Readlink(CancellationToken ct, string rel, out string target)
    {
        target = "";
        Errno err = RoundTrip(ct, new RPCFSRequest { Op = "readlink", Path = ToWire(rel) }, out RPCFSResponse? resp);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (resp!.Entry is not null)
        {
            target = FromWire(resp.Entry.LinkTarget);
            return Errno.NOERRNO;
        }
        return Errno.EIO;
    }

    public Errno Symlink(CancellationToken ct, string target, string linkRel) =>
        RoundTrip(ct, new RPCFSRequest { Op = "symlink", Path = ToWire(linkRel), Target = ToWire(target) }, out _);

    public Errno Watch(CancellationToken ct, string rel) =>
        RoundTrip(ct, new RPCFSRequest { Op = "watch", Path = ToWire(rel) }, out _);

    public Errno Unwatch(CancellationToken ct, string rel) =>
        RoundTrip(ct, new RPCFSRequest { Op = "unwatch", Path = ToWire(rel) }, out _);
}
