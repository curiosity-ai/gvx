// Port of pkg/gvx/checkpoint.go and checkpoint_bundle_file.go: the
// pre-opened checkpoint bundle files, Sandbox.Checkpoint and
// CheckpointStream with their guards, quiescing, and manifests, and the tar
// form of a streamed bundle. Plus the checkpoint helpers of control_exec.go,
// control_mount.go, control_net.go, and unix_forward.go.

using Gvx.Errors;
using Gvx.Netbackend;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.State.Stateio;
using Gvx.Specs;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using Linux = Gvx.Abi.Linux;
using GoTime = Gvx.Time.GoTime;
using TuningValues = Gvx.Tuning.Values;
using WatchdogT = Gvx.Sentry.Watchdog;

namespace Gvx.Sdk;

/// <summary>Configures Sandbox.Checkpoint and CheckpointStream (Go: CheckpointOptions).</summary>
public sealed record CheckpointOptions
{
    /// <summary>Resumes the sandbox after the bundle is written; otherwise the guest stops.</summary>
    public bool LeaveRunning { get; init; }

    /// <summary>Detaches and kills active exec sessions before saving.</summary>
    public bool Force { get; init; }
}

/// <summary>The four pre-opened files of a checkpoint bundle (Go: checkpointBundleFiles).</summary>
internal sealed class CheckpointBundleFiles : IDisposable
{
    public string Dir = "";
    public FileStream? Manifest;
    public FileStream? State;
    public FileStream? PagesMeta;
    public FileStream? Pages;

    /// <summary>Runs after the kernel save and before the manifest; tests inject failures.</summary>
    public Action? AfterSave;

    // Go: openCheckpointBundleFiles.
    public static CheckpointBundleFiles Open(string dir)
    {
        try
        {
            // os.MkdirAll(dir, 0o700) leaves an existing directory alone.
            if (OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(dir);
            }
            else
            {
                Directory.CreateDirectory(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw GvxErrors.Errorf($"gvx: create checkpoint directory {GoText.Quote(dir)}: {e.Message}", e);
        }
        var files = new CheckpointBundleFiles { Dir = dir };
        try
        {
            files.Manifest = OpenWritable(dir, GvxSdk.CheckpointManifestFileName);
            files.State = OpenWritable(dir, GvxSdk.CheckpointStateFileName);
            files.PagesMeta = OpenWritable(dir, GvxSdk.CheckpointPagesMetaFileName);
            files.Pages = OpenWritable(dir, GvxSdk.CheckpointPagesFileName);
        }
        catch
        {
            files.Dispose();
            throw;
        }
        return files;
    }

    private static FileStream OpenWritable(string dir, string name)
    {
        string p = HostFiles.Join(dir, name);
        try
        {
            return GvxSdk.OpenBundleFileWrite(dir, name);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or GvxException)
        {
            throw GvxErrors.Errorf($"gvx: pre-open checkpoint file {GoText.Quote(p)}: {e.Message}", e);
        }
    }

    private FileStream?[] All => [Manifest, State, PagesMeta, Pages];

    // Go: rewindAndTruncate.
    public void RewindAndTruncate()
    {
        foreach (FileStream? f in All)
        {
            if (f is null)
            {
                throw new GvxException("gvx: checkpoint bundle file is closed");
            }
            try
            {
                f.Seek(0, SeekOrigin.Begin);
                f.SetLength(0);
            }
            catch (IOException e)
            {
                throw GvxErrors.Errorf($"gvx: truncate checkpoint file {GoText.Quote(f.Name)}: {e.Message}", e);
            }
        }
    }

    // Go: syncAll.
    public void SyncAll()
    {
        foreach (FileStream? f in new[] { Pages, PagesMeta, State, Manifest })
        {
            if (f is null)
            {
                continue;
            }
            try
            {
                f.Flush(flushToDisk: true);
            }
            catch (IOException e)
            {
                throw GvxErrors.Errorf($"gvx: sync checkpoint file {GoText.Quote(f.Name)}: {e.Message}", e);
            }
        }
    }

    public void Dispose()
    {
        Manifest?.Dispose();
        State?.Dispose();
        PagesMeta?.Dispose();
        Pages?.Dispose();
        Manifest = State = PagesMeta = Pages = null;
    }
}

/// <summary>
/// A stream over another that flushes but never closes it (Go:
/// nopCloseWriter), so the state writers leave the pre-opened files open.
/// </summary>
internal sealed class NopCloseStream(Stream inner) : Stream
{
    public override bool CanRead => inner.CanRead;

    public override bool CanSeek => false;

    public override bool CanWrite => inner.CanWrite;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);

    public override int Read(Span<byte> buffer) => inner.Read(buffer);

    public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);

    public override void Write(ReadOnlySpan<byte> buffer) => inner.Write(buffer);

    public override void Flush() => inner.Flush();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            inner.Flush();
        }
        base.Dispose(disposing);
    }
}

/// <summary>A Go io.Writer over a Stream, for stateio.NewIOWriter.</summary>
internal sealed class StreamIOWriter(Stream s) : Gvx.Io.IWriter
{
    public Errno Write(ReadOnlySpan<byte> p, out int n)
    {
        try
        {
            s.Write(p);
            n = p.Length;
            return Errno.NOERRNO;
        }
        catch (IOException)
        {
            n = 0;
            return Errno.EIO;
        }
    }
}

/// <summary>A Go io.ReaderAt over a FileStream, for stateio.NewIOReader.</summary>
internal sealed class FileReaderAt(FileStream f) : Gvx.Secio.IReaderAt
{
    public Errno ReadAt(Span<byte> dst, long off, out int n)
    {
        n = 0;
        try
        {
            while (n < dst.Length)
            {
                int r = RandomAccess.Read(f.SafeFileHandle, dst[n..], off + n);
                if (r == 0)
                {
                    return n == dst.Length ? Errno.NOERRNO : GoErr.EOF;
                }
                n += r;
            }
            return Errno.NOERRNO;
        }
        catch (IOException)
        {
            return Errno.EIO;
        }
    }
}

public static partial class GvxSdk
{
    /// <summary>ErrCheckpointExecActive.</summary>
    internal static GvxSentinel ErrCheckpointExecActive => GvxErrors.ErrCheckpointExecActive;

    /// <summary>
    /// openBundleFile for writing: name must be a regular file directly in
    /// dir, or absent; it is created with mode 0600.
    /// </summary>
    internal static FileStream OpenBundleFileWrite(string dir, string name)
    {
        Errno e = HostFiles.TryStat(dir, out HostStat ds);
        if (e != Errno.NOERRNO)
        {
            throw new GoPathException("open", dir, e);
        }
        if (!ds.IsDir)
        {
            throw new GoPathException("open", dir, Errno.ENOTDIR);
        }
        string p = HostFiles.Join(dir, name);
        e = HostFiles.TryStat(p, out HostStat st, follow: false);
        if (e == Errno.NOERRNO)
        {
            if (!st.IsRegular)
            {
                throw new GvxException($"{name} is not a regular file (mode {st.ModeString()})");
            }
        }
        else if (e != Errno.ENOENT)
        {
            throw new GoPathException("statat", name, e);
        }
        var opts = new FileStreamOptions
        {
            Mode = FileMode.OpenOrCreate,
            Access = FileAccess.ReadWrite,
            Share = FileShare.ReadWrite | FileShare.Delete,
        };
        if (!OperatingSystem.IsWindows())
        {
            opts.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }
        return new FileStream(p, opts);
    }

    /// <summary>
    /// The checkpoint bundle as a tar stream of manifest.json, state.img,
    /// pages.meta, and pages.img, each with mode 0600 (Go: writeCheckpointTar).
    /// now, if given, replaces the clock (tests).
    /// </summary>
    internal static void WriteCheckpointTar(Stream dst, byte[] manifest, byte[] state, byte[] pagesMeta, byte[] pages, GoTime? now = null)
    {
        GoTime mtime = (now ?? GoTime.Now()).UTC();
        var tw = new Gvx.GoTarWriter(dst);
        foreach ((string name, byte[] data) in new[]
        {
            (CheckpointManifestFileName, manifest),
            (CheckpointStateFileName, state),
            (CheckpointPagesMetaFileName, pagesMeta),
            (CheckpointPagesFileName, pages),
        })
        {
            try
            {
                var hdr = new Gvx.GoTarHeader
                {
                    Name = name,
                    Mode = 0x180 /* 0600 */,
                    Size = data.Length,
                    Typeflag = Gvx.GoTarHeader.TypeReg,
                };
                hdr.SetModTimeUnixNano(mtime.UnixNano());
                tw.WriteHeader(hdr);
            }
            catch (Exception e) when (e is IOException or InvalidOperationException)
            {
                throw GvxErrors.Errorf($"gvx: write tar header {name}: {e.Message}", e);
            }
            try
            {
                tw.Write(data);
            }
            catch (Exception e) when (e is IOException or InvalidOperationException)
            {
                throw GvxErrors.Errorf($"gvx: write tar body {name}: {e.Message}", e);
            }
        }
        try
        {
            tw.Close();
        }
        catch (Exception e) when (e is IOException or InvalidOperationException)
        {
            throw GvxErrors.Errorf($"gvx: close checkpoint tar stream: {e.Message}", e);
        }
    }
}

public sealed partial class Sandbox
{
    private CheckpointBundleFiles? _ckptFiles;
    private string _cleanCkptDir = "";
    private string _absCkptDir = "";
    private int _checkpointStopped;

    // Go: the CheckpointDir part of initControlState.
    private void InitCheckpointDir()
    {
        string dir = GoText.TrimSpace(_cfg.CheckpointDir);
        if (dir.Length == 0)
        {
            return;
        }
        _cleanCkptDir = Gvx.GoPath.Clean(dir);
        try
        {
            _absCkptDir = Gvx.GoPath.Clean(Path.GetFullPath(_cleanCkptDir));
        }
        catch (Exception e) when (e is IOException or ArgumentException)
        {
        }
    }

    // Go: validateCheckpointDir.
    private Gvx.GvxControl.ProtoException? CheckCheckpointDir(string reqDir)
    {
        if (_cleanCkptDir.Length == 0)
        {
            return Gvx.GvxControl.ControlErrors.New(Gvx.GvxControl.ErrorCode.InvalidArgument, "sandbox was started without -checkpoint-dir");
        }
        string trimmed = GoText.TrimSpace(reqDir);
        if (trimmed.Length == 0)
        {
            return null;
        }
        string reqClean = Gvx.GoPath.Clean(trimmed);
        if (reqClean == _cleanCkptDir || (_absCkptDir.Length != 0 && reqClean == _absCkptDir))
        {
            return null;
        }
        return Gvx.GvxControl.ControlErrors.New(Gvx.GvxControl.ErrorCode.InvalidArgument,
            $"checkpoint directory {GoText.Quote(trimmed)} does not match pre-opened -checkpoint-dir {GoText.Quote(_cleanCkptDir)}");
    }

    // Go: checkEphemeralCheckpointGuard.
    private void CheckEphemeralCheckpointGuard()
    {
        lock (_mu)
        {
            if (_hasEphemeralVolume)
            {
                throw GvxErrors.ErrCheckpointEphemeralVolume;
            }
        }
    }

    // Go: hasShapedNATControlTunnel.
    private bool HasShapedNATControlTunnel()
    {
        lock (_mu)
        {
            return _shapedNATTunnels != 0;
        }
    }

    // Go: rpcSaveQuiescers.
    private List<RpcMountEntry> RpcSaveQuiescers()
    {
        lock (_rpcMountsMu)
        {
            return [.. _rpcMounts.Values.Where(static e => e.Handle is not null)];
        }
    }

    // Go: forceStopExecSessions.
    private void ForceStopExecSessions(CancellationToken ct, KernelT k)
    {
        List<ExecSession> sessions;
        lock (_execMu)
        {
            sessions = [.. _execSessions.Values];
        }
        foreach (ExecSession sess in sessions)
        {
            sess.Cancel?.Invoke();
            if (sess.Tg is not null)
            {
                _ = k.SendExternalSignalThreadGroup(sess.Tg, new Gvx.Abi.SignalInfo { Signo = (int)Linux.SIGKILL });
            }
        }
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
        wait.CancelAfter(TimeSpan.FromSeconds(5));
        foreach (ExecSession sess in sessions)
        {
            if (sess.Done is null)
            {
                continue;
            }
            try
            {
                sess.Done.Wait(wait.Token);
            }
            catch (OperationCanceledException)
            {
                throw new GvxException(ct.IsCancellationRequested ? "context canceled" : "context deadline exceeded");
            }
        }
    }

    // Go: drainDialedUnixConnsForSave.
    private void DrainDialedUnixConnsForSave()
    {
        List<UnixEndpointConn> dialed;
        lock (_unixFwdMu)
        {
            dialed = [.. _dialedUnixConns];
        }
        foreach (UnixEndpointConn c in dialed)
        {
            _ = c.Close();
        }
        WaitIdle(_dialedUnixIO);
    }

    // Go: detachRPCMountsForStop.
    private void DetachRPCMountsForStop()
    {
        List<RpcMountEntry> entries;
        lock (_rpcMountsMu)
        {
            foreach (RpcMountEntry e in _rpcMounts.Values)
            {
                Volatile.Write(ref e.CheckpointClosing, 1);
            }
            entries = [.. _rpcMounts.Values];
        }
        foreach (RpcMountEntry e in entries)
        {
            if (e.Stream is { } st)
            {
                using var notify = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                try
                {
                    st.SendEvent(notify.Token, "rpcfs.detached", new Dictionary<string, string> { ["target"] = e.Target, ["reason"] = "checkpoint" });
                }
                catch (Exception ex) when (IsStreamSendError(ex))
                {
                }
                try
                {
                    st.CloseEvents();
                }
                catch (Exception ex) when (IsStreamSendError(ex))
                {
                }
            }
            e.Handle?.DetachClient();
            e.Cancel?.Invoke();
        }
    }

    // The errors a send on a control stream reports: Go ignores them in
    // detachRPCMountsForStop. A stream whose peer already ended it throws
    // the RunscException of ControlErrors.Wrap, so catching only
    // ProtoException let it escape with the guest paused.
    private static bool IsStreamSendError(Exception ex) =>
        ex is Gvx.Runsc.RunscException or IOException or OperationCanceledException or ObjectDisposedException;

    // Go: guestNICCount.
    private int GuestNICCount()
    {
        Gvx.Tcpip.Stack.Stack? st;
        lock (_mu)
        {
            st = _netStack;
        }
        return st?.NICInfo().Count ?? 0;
    }

    // Go: snapshotEth0. The guest must be paused.
    private ManifestEth0? SnapshotEth0()
    {
        if (_cfg.NetworkMode != NetworkMode.NAT && _cfg.NetworkMode != NetworkMode.Link)
        {
            return null;
        }
        Gvx.Tcpip.Stack.Stack? st;
        lock (_mu)
        {
            st = _netStack;
        }
        if (!NatForwarder.SnapshotEth0Config(st, out Eth0Config cfg))
        {
            return null;
        }
        return new ManifestEth0
        {
            Addresses = cfg.Addresses.Count == 0 ? null : [.. cfg.Addresses],
            MTU = cfg.MTU,
            Routes = cfg.Routes.Count == 0 ? null : [.. cfg.Routes.Select(static r => new ManifestEth0Route { Destination = r.Destination, Gateway = r.Gateway, MTU = r.MTU })],
        };
    }

    // The manifest view of the configured mounts.
    private List<PreparedMountInfo> PreparedMountInfos()
    {
        lock (_mu)
        {
            return [.. _mounts.Select(static sm => new PreparedMountInfo
            {
                Mount = sm.Mount,
                HostPath = sm.HostPath,
                HostFile = sm.HostFile,
                BackingReadOnly = sm.BackingReadOnly,
                Dynamic = sm.Dynamic,
                HasWorkspace = sm.Workspace is not null,
                HasVolume = sm.Volume is not null,
                HasUpperVolume = sm.UpperVolume is not null,
            })];
        }
    }

    // Go: buildCheckpointManifest.
    private CheckpointManifest BuildCheckpointManifest()
    {
        string arch;
        List<string> layerDigests;
        bool hasRootVol;
        string netMode;
        string platName;
        lock (_mu)
        {
            arch = _cfg.Architecture.Length != 0 ? _cfg.Architecture : HostFiles.Goarch;
            layerDigests = [.. _layerDigests];
            hasRootVol = _rootVolume is not null;
            netMode = _cfg.NetworkMode;
            platName = _platName;
        }
        List<ManifestMount>? mounts = GvxSdk.SandboxManifestMounts(PreparedMountInfos());
        bool natReq = _natPolicy.RequiredOnRestore();
        (long version, bool natPolicyField) = GvxSdk.ManifestVersion(mounts, natReq);
        lock (_rpcMountsMu)
        {
            if (_rpcMounts.Count > 0)
            {
                var rpcEntries = new List<ManifestMount>(_rpcMounts.Count);
                foreach (RpcMountEntry rm in _rpcMounts.Values)
                {
                    rpcEntries.Add(new ManifestMount
                    {
                        Type = MountKind.RPCFS,
                        GuestPath = rm.Target,
                        ReadOnly = rm.ReadOnly,
                        Kind = "rpcfs",
                        Dynamic = true,
                        Label = rm.Label,
                        SingleFile = rm.SingleFile,
                    });
                }
                rpcEntries.Sort(static (a, b) => string.CompareOrdinal(a.GuestPath, b.GuestPath));
                mounts ??= [];
                mounts.AddRange(rpcEntries);
            }
        }
        return new CheckpointManifest
        {
            Version = version,
            GOOS = HostFiles.Goos,
            GOARCH = HostFiles.Goarch,
            Platform = platName,
            Arch = arch,
            UserAddressHoles = null,
            LayerDigests = layerDigests.Count == 0 ? null : layerDigests,
            RootVolume = hasRootVol,
            Mounts = mounts is { Count: > 0 } ? mounts : null,
            NetMode = netMode,
            NATPolicyRequired = natPolicyField,
            CreatedAt = GoTime.Now().UTC(),
        };
    }

    // The manifest bytes: json.MarshalIndent with two spaces and a newline.
    private byte[] ManifestBytes(ManifestEth0? eth0)
    {
        CheckpointManifest m = BuildCheckpointManifest();
        m.Eth0 = eth0;
        TuningValues tune;
        lock (_mu)
        {
            tune = _cfg.Tuning;
        }
        (m.MemoryLimitBytes, _) = GvxSdk.EffectiveMemoryLimit(Volatile.Read(ref _liveMemoryBytes), GvxSdk.HostMemory().Bytes, tune);
        byte[] indented = SpecJson.Indent(m.MarshalJSON(), "", "  ");
        return [.. indented, (byte)'\n'];
    }

    // The checkpoint quiescers of the network components, with resume
    // functions that report errors (Go: saveQuiescersLocked). _mu must be held.
    private List<(Action Quiesce, Func<Exception?> Resume)> CheckpointQuiescersLocked()
    {
        var out_ = new List<(Action, Func<Exception?>)>();
        if (_natForwarder is { } nf)
        {
            out_.Add((nf.QuiesceForSave, () => nf.ResumeAfterSave() is { } e ? new GvxException(e.Message) : null));
        }
        if (_portForwarder is { } pf)
        {
            out_.Add((pf.QuiesceForSave, () => pf.ResumeAfterSave() is { } e ? new GvxException(e.Message) : null));
        }
        if (_packetLink is { } pl)
        {
            out_.Add((pl.QuiesceForSave, () => pl.ResumeAfterSave() is { } e ? new GvxException(e.Message) : null));
        }
        if (_wgEndpoint is { } wg)
        {
            out_.Add((wg.QuiesceForSave, () => wg.ResumeAfterSave() is { } e ? new GvxException(e.Message) : null));
        }
        return out_;
    }

    /// <summary>
    /// Saves the running sandbox into the files that New or Restore
    /// pre-opened under Config.CheckpointDir (Go: Checkpoint). With
    /// LeaveRunning the sandbox resumes; otherwise the guest kernel stops and
    /// Run returns 0.
    /// </summary>
    public void Checkpoint(CancellationToken ct, CheckpointOptions opts) =>
        CheckpointCore(ct, opts, stream: null);

    /// <summary>
    /// Captures a checkpoint bundle in memory and writes it to dst as a tar
    /// archive of manifest.json, state.img, pages.meta, and pages.img (Go:
    /// CheckpointStream).
    /// </summary>
    public void CheckpointStream(CancellationToken ct, CheckpointOptions opts, Stream dst) =>
        CheckpointCore(ct, opts, (m, s, pm, p) => GvxSdk.WriteCheckpointTar(dst, m, s, pm, p));

    /// <summary>
    /// The shared body of Checkpoint (stream null: the pre-opened files) and
    /// checkpointStreamRun (stream set: in-memory buffers handed to stream).
    /// </summary>
    internal void CheckpointCore(CancellationToken ct, CheckpointOptions opts, Action<byte[], byte[], byte[], byte[]>? stream)
    {
        GvxStateModel.Register();
        CheckHttpProxyCheckpoint();
        CheckEphemeralCheckpointGuard();
        CheckExtensionCheckpointGuard();
        CheckpointBundleFiles? files;
        lock (_mu)
        {
            files = _ckptFiles;
        }
        if (stream is null && files is null)
        {
            throw GvxErrors.Errorf($"{GvxErrors.ErrInvalidConfig.Message}: Config.CheckpointDir must be set before New or Restore", GvxErrors.ErrInvalidConfig);
        }
        // Wait for kernel startup before taking _opMu and _ckptMu.
        System.Threading.Tasks.Task ready = _kernelReady.Task, done = _runDone.Task;
        int which;
        try
        {
            which = System.Threading.Tasks.Task.WaitAny([ready, done], ct);
        }
        catch (OperationCanceledException)
        {
            throw new GvxException("context canceled");
        }
        if (which == 1 && !ready.IsCompleted)
        {
            throw new GvxException("gvx: sandbox exited before Checkpoint started");
        }

        _opMu.Lock();
        bool opLocked = true;
        _ckptMu.Enter();
        bool ckptLocked = true;
        try
        {
            CheckEphemeralCheckpointGuard();
            CheckExtensionCheckpointGuard();
            KernelT? k;
            WatchdogT? dog;
            List<(Action Quiesce, Func<Exception?> Resume)> quiescers;
            bool alreadyPaused, alreadyQuiesced;
            lock (_mu)
            {
                files = _ckptFiles;
                k = _activeKernel;
                dog = _activeWatchdog;
                quiescers = CheckpointQuiescersLocked();
                alreadyPaused = _userPaused;
                alreadyQuiesced = _userPauseQuiesced;
            }
            if (stream is null && files is null)
            {
                throw GvxErrors.Errorf($"{GvxErrors.ErrInvalidConfig.Message}: Config.CheckpointDir must be set before New or Restore", GvxErrors.ErrInvalidConfig);
            }
            if (k is null)
            {
                throw new GvxException("gvx: sandbox is not running");
            }
            if (HasShapedNATControlTunnel())
            {
                throw GvxErrors.ErrCheckpointNATTunnelActive;
            }
            List<RpcMountEntry> rpcQuiescers = RpcSaveQuiescers();
            if (ActiveExecCount() > 0)
            {
                if (!opts.Force)
                {
                    throw GvxErrors.ErrCheckpointExecActive;
                }
                if (alreadyPaused)
                {
                    throw GvxErrors.Errorf($"{GvxErrors.ErrCheckpointExecActive.Message}: cannot force-stop exec sessions while sandbox is paused", GvxErrors.ErrCheckpointExecActive);
                }
                ForceStopExecSessions(ct, k);
            }

            if (!alreadyPaused)
            {
                dog?.Stop();
                k.Pause();
            }
            // From here until the guest resumes or dies, every exit restores
            // the prior pause, quiesce, and watchdog state.
            bool paused = true;
            IContext kCtx = k.SupervisorContext();
            int nicsBefore = GuestNICCount();
            bool quiescedHere = false, rpcQuiescedHere = false;
            Exception? ResumeOrRestore(Exception? err)
            {
                if (!paused)
                {
                    return err;
                }
                paused = false;
                k.BeforeResume(kCtx);
                if (err is not null && !opts.LeaveRunning && GuestNICCount() < nicsBefore)
                {
                    err = GvxErrors.Join(err, new GvxException("gvx: the failed checkpoint removed the guest network configuration, so the guest was stopped"));
                    k.Kill(Linux.WaitStatusTerminationSignal(Linux.SIGKILL));
                    lock (_mu)
                    {
                        _userPaused = false;
                        _userPauseQuiesced = false;
                    }
                    alreadyPaused = false;
                }
                if (quiescedHere)
                {
                    foreach ((_, Func<Exception?> resume) in quiescers)
                    {
                        if (resume() is { } rerr)
                        {
                            err = GvxErrors.Join(err, GvxErrors.Errorf($"gvx: resume network backend after checkpoint: {rerr.Message}", rerr));
                        }
                    }
                }
                if (rpcQuiescedHere)
                {
                    foreach (RpcMountEntry q in rpcQuiescers)
                    {
                        if (q.Handle!.ResumeAfterSave() is var rerr && rerr != Errno.NOERRNO)
                        {
                            err = GvxErrors.Join(err, new GvxException($"gvx: resume rpcfs mount after checkpoint: {rerr.Message()}"));
                        }
                    }
                }
                if (!alreadyPaused)
                {
                    dog?.Start();
                    k.Unpause();
                }
                k.OnCheckpointAttempt(err);
                return err;
            }

            Exception? failure = null;
            byte[]? manifestBytes = null;
            var stateBuf = new MemoryStream();
            var pagesMetaBuf = new MemoryStream();
            var pagesBuf = new MemoryStream();
            try
            {
                if (k.ReceiveTaskStatesChecked() is { } perr)
                {
                    throw GvxErrors.Errorf($"gvx: capture task states for checkpoint: {perr.Message}", perr);
                }
                SyncAndVerifyCappedVolumes(k);
                if (stream is null)
                {
                    files!.RewindAndTruncate();
                }
                if (!alreadyQuiesced)
                {
                    foreach ((Action q, _) in quiescers)
                    {
                        q();
                    }
                    quiescedHere = true;
                }
                if (rpcQuiescers.Count > 0)
                {
                    foreach (RpcMountEntry q in rpcQuiescers)
                    {
                        q.Handle!.QuiesceForSave();
                    }
                    rpcQuiescedHere = true;
                }
                DrainDialedUnixConnsForSave();
                ManifestEth0? eth0 = SnapshotEth0();

                Stream stateOut = stream is null ? new NopCloseStream(files!.State!) : stateBuf;
                Stream metaOut = stream is null ? new NopCloseStream(files!.PagesMeta!) : pagesMetaBuf;
                Stream pagesOut = stream is null ? new NopCloseStream(files!.Pages!) : pagesBuf;
                SaveKernelWithStdioQuiesce(k, kCtx, new BufioWriteCloser(stateOut), new BufioWriteCloser(metaOut),
                    new IOWriter(new StreamIOWriter(pagesOut), 256 << 10, 64, 4), opts.LeaveRunning);

                if (stream is null && files!.AfterSave is { } after)
                {
                    try
                    {
                        after();
                    }
                    catch (Exception e) when (e is GvxException or IOException)
                    {
                        throw GvxErrors.Errorf($"gvx: after checkpoint save: {e.Message}", e);
                    }
                }
                manifestBytes = ManifestBytes(eth0);
                if (stream is null)
                {
                    try
                    {
                        files!.Manifest!.Write(manifestBytes);
                    }
                    catch (IOException e)
                    {
                        throw GvxErrors.Errorf($"gvx: write checkpoint manifest: {e.Message}", e);
                    }
                    files.SyncAll();
                }
                var attrs = new Dictionary<string, string> { ["leave_running"] = opts.LeaveRunning ? "true" : "false" };
                if (stream is not null)
                {
                    attrs["stream"] = "true";
                }
                EmitEvent("lifecycle", "checkpoint", attrs);
            }
            catch (Exception e) when (e is GvxException or IOException or InvalidOperationException or Gvx.State.StateException or NotSupportedException)
            {
                failure = e;
            }
            if (failure is not null)
            {
                Exception? err = ResumeOrRestore(failure is GvxException ? failure : GvxErrors.Errorf($"gvx: save kernel state: {failure.Message}", failure));
                throw err is GvxException ge ? ge : GvxErrors.Errorf(err!.Message, err);
            }

            if (opts.LeaveRunning)
            {
                k.SetSaveSuccess(false);
                if (ResumeOrRestore(null) is { } rerr)
                {
                    throw rerr is GvxException ge ? ge : GvxErrors.Errorf(rerr.Message, rerr);
                }
                _ckptMu.Exit();
                ckptLocked = false;
                _opMu.Unlock();
                opLocked = false;
                stream?.Invoke(manifestBytes!, stateBuf.ToArray(), pagesMetaBuf.ToArray(), pagesBuf.ToArray());
                return;
            }

            // Keep the guest paused while the caller streams the bundle, so
            // Run cannot exit and close the control server mid-transfer.
            Exception? streamErr = null;
            if (stream is not null)
            {
                try
                {
                    stream(manifestBytes!, stateBuf.ToArray(), pagesMetaBuf.ToArray(), pagesBuf.ToArray());
                }
                catch (Exception e) when (e is GvxException or IOException or OperationCanceledException or Gvx.GvxControl.ProtoException)
                {
                    streamErr = e;
                }
            }
            paused = false;
            DetachRPCMountsForStop();
            Volatile.Write(ref _checkpointStopped, 1);
            lock (_mu)
            {
                _userPaused = false;
                _userPauseQuiesced = false;
            }
            k.SetSaveSuccess(false);
            k.Kill(Linux.WaitStatusExit(0));
            dog?.Start();
            k.Unpause();
            k.OnCheckpointAttempt(null);
            ClearActiveKernel();
            _ckptMu.Exit();
            ckptLocked = false;
            _opMu.Unlock();
            opLocked = false;
            if (streamErr is not null)
            {
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(streamErr).Throw();
            }
            try
            {
                done.Wait(ct);
            }
            catch (OperationCanceledException)
            {
                throw new GvxException("context canceled");
            }
        }
        finally
        {
            if (ckptLocked)
            {
                _ckptMu.Exit();
            }
            if (opLocked)
            {
                _opMu.Unlock();
            }
        }
    }

    // Go: syncAndVerifyCappedVolumes. Verifies each live capped ext4lite
    // volume while the tasks are paused, prunes unmounted entries, and
    // refreshes the guest read-only flags.
    private void SyncAndVerifyCappedVolumes(KernelT k)
    {
        List<CappedVolumeBinding> capped;
        lock (_mu)
        {
            capped = [.. _cappedVolumes];
        }
        if (capped.Count == 0)
        {
            return;
        }
        IContext sctx = k.SupervisorContext();
        Gvx.Sentry.Vfs.VirtualDentry root = default;
        Gvx.Sentry.Vfs.MountNamespace? mntns = null;
        Exception? rootErr = null;
        try
        {
            (root, mntns) = GuestRoot(sctx, k);
        }
        catch (GvxException e)
        {
            rootErr = e;
        }
        try
        {
            Gvx.Sentry.Vfs.VirtualFilesystem vfsObj = k.VFS();
            var creds = Gvx.Sentry.Kernel.Auth.Credentials.NewRootCredentials(k.RootUserNamespace()!);
            IContext sctxWithRoot = rootErr is null ? WithGuestVFS(sctx, root, mntns!) : sctx;
            var seen = new HashSet<object>(ReferenceEqualityComparer.Instance);
            foreach (CappedVolumeBinding cv in capped)
            {
                if (!seen.Add(cv.Volume))
                {
                    continue;
                }
                if (!cv.Volume.LiveUniqueID(out string uniqueID))
                {
                    lock (_mu)
                    {
                        _mounts.RemoveAll(sm => ReferenceEquals(sm.Volume, cv.Volume));
                    }
                    continue;
                }
                string label = uniqueID.Length != 0 ? uniqueID : cv.GuestPath;
                if (rootErr is not null)
                {
                    throw GvxErrors.Errorf($"gvx: inspect guest root for capped volume {GoText.Quote(label)}: {rootErr.Message}", rootErr);
                }
                List<string> candidates;
                lock (_mu)
                {
                    candidates = [.. _mounts.Where(sm => ReferenceEquals(sm.Volume, cv.Volume) && sm.Mount.SizeBytes == cv.MaxBytes).Select(static sm => sm.Mount.GuestPath)];
                }
                bool liveAtUniqueID = false;
                var liveByPath = new Dictionary<string, bool>(StringComparer.Ordinal);
                foreach (string gp in candidates)
                {
                    var pop = new Gvx.Sentry.Vfs.PathOperation { Root = root, Start = root, Path = Gvx.Fspath.Path.Parse(System.Text.Encoding.UTF8.GetBytes(gp)), FollowFinalSymlink = false };
                    if (vfsObj.GetDentryAt(sctxWithRoot, creds, ref pop, new Gvx.Sentry.Vfs.GetDentryOptions(), out Gvx.Sentry.Vfs.VirtualDentry vd) != Errno.NOERRNO)
                    {
                        continue;
                    }
                    bool isMountRoot = ReferenceEquals(vd.Dentry, vd.Mount.Root()) && Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite.FilesystemUsesVolume(vd.Mount.Filesystem(), cv.Volume);
                    bool liveRO = vd.Mount.ReadOnly();
                    vd.DecRef(sctxWithRoot);
                    if (!isMountRoot)
                    {
                        continue;
                    }
                    liveByPath[gp] = liveRO;
                    if (gp == uniqueID)
                    {
                        liveAtUniqueID = true;
                    }
                }
                if (!liveAtUniqueID)
                {
                    throw new GvxException($"gvx: capped volume at {GoText.Quote(label)} was detached or overmounted while references remain open; close open descriptors before checkpointing");
                }
                lock (_mu)
                {
                    var pruned = new List<SandboxMount>(_mounts.Count);
                    foreach (SandboxMount sm in _mounts)
                    {
                        if (ReferenceEquals(sm.Volume, cv.Volume))
                        {
                            if (!liveByPath.TryGetValue(sm.Mount.GuestPath, out bool ro))
                            {
                                continue;
                            }
                            sm.Mount = sm.Mount with { ReadOnly = ro };
                        }
                        pruned.Add(sm);
                    }
                    _mounts = pruned;
                }
            }
        }
        finally
        {
            if (rootErr is null)
            {
                root.DecRef(sctx);
                mntns!.DecRef(sctx);
            }
        }
    }

    // Go: saveKernelWithStdioQuiesce. Holds the save barrier of every stdin
    // pump and TTY reader across the kernel save.
    private void SaveKernelWithStdioQuiesce(KernelT k, IContext kCtx, Stream stateWriter, Stream pagesMetaWriter, IAsyncWriter pagesWriter, bool leaveRunning)
    {
        List<ISaveQuiescer> stdio;
        lock (_mu)
        {
            stdio = [.. _stdioQuiescers];
        }
        foreach (ISaveQuiescer q in stdio)
        {
            q.QuiesceForSave();
        }
        try
        {
            k.SaveTo(kCtx, stateWriter, pagesMetaWriter, pagesWriter, appMFExcludeCommittedZeroPages: true, resume: leaveRunning, graphEngine: null,
                vfsOpts: new Gvx.Sentry.Vfs.PrepareSaveOptions { ValidateMetadata = true });
        }
        catch (Exception e) when (e is Gvx.State.StateException or IOException or InvalidOperationException or NotSupportedException)
        {
            throw GvxErrors.Errorf($"gvx: save kernel state: {e.Message}", e);
        }
        finally
        {
            foreach (ISaveQuiescer q in stdio)
            {
                q.ResumeAfterSave();
            }
        }
    }
}
