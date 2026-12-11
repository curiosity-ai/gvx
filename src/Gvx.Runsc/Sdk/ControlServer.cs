// Port of pkg/gvx/control_server.go: the capability list, ServeControl and
// ShutdownControl, the stream dispatcher, and the helpers that every control
// handler shares. The event hub lives in Sandbox.cs; guestRoot and
// withGuestVFS live in UnixForward.cs.
//
// The checkpoint methods are in Checkpoint.cs. mount.serve lives in
// ControlRpcfs.cs.

using Gvx.GvxControl;
using Gvx.Runsc;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using GvxStream = Gvx.GvxControl.Stream;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using TuningKeys = Gvx.Tuning.Tuning;

namespace Gvx.Sdk;

public sealed partial class Sandbox : IHandler
{
    private Server? _controlSrv;

    // Go: controlListener.
    private NetListener? ControlListenerOf() => _cfg.ControlListener ?? _cfg.CheckpointListener;

    /// <summary>
    /// The active control protocol capability list after lockdown
    /// availability, Config.ControlPolicy, and Config.ControlDisable (Go:
    /// ControlCapabilities).
    /// </summary>
    public List<string> ControlCapabilities()
    {
        bool locked;
        bool hasNATPolicy;
        bool hasPortForwarder;
        bool hasCkptDir;
        Config cfg;
        lock (_mu)
        {
            locked = _lockdown.Applied;
            hasNATPolicy = _natPolicy is not null;
            hasPortForwarder = _portForwarder is not null;
            hasCkptDir = _ckptFiles is not null;
            cfg = _cfg;
        }
        var avail = new List<string>
        {
            Cap.Ping,
            Cap.Inspect,
            Cap.Stats,
            Cap.Events,
            Cap.Pause,
            Cap.Stop,
            Cap.CheckpointStream,
            Cap.Exec,
            Cap.ExecTTY,
            Cap.FSExport,
            Cap.FSImport,
            Cap.ResourceMemory,
            Cap.ResourceCPU,
            Cap.ResourcePids,
            Cap.ResourceTuning,
            Cap.NetDial,
            Cap.UnixForward,
            Cap.MountList,
            Cap.MountTmpfs,
            Cap.MountRemount,
            Cap.MountRemove,
            Cap.MountServe,
            Cap.ProcList,
            Cap.ProcSignal,
            Cap.KernelLog,
            Cap.KernelLogClear,
            Cap.Debug,
        };
        if (hasCkptDir)
        {
            avail.Add(Cap.CheckpointLocal);
        }
        if (hasNATPolicy)
        {
            avail.Add(Cap.NATPolicyRead);
            avail.Add(Cap.NATPolicyWrite);
        }
        if (cfg.NetworkMode == NetworkMode.NAT)
        {
            avail.Add(Cap.ResourceNetwork);
        }
        if (cfg.NetworkMode == NetworkMode.NAT || hasPortForwarder)
        {
            avail.Add(Cap.PortList);
            avail.Add(Cap.PortRemove);
            if (!locked || (cfg.NetworkMode == NetworkMode.NAT && (cfg.AutoPublishPorts || cfg.DynamicPorts || GvxSdk.HasLoopbackBindAddr(cfg.DynamicPortAddrs))))
            {
                avail.Add(Cap.PortDynamicLoopback);
            }
            if (cfg.NetworkMode == NetworkMode.NAT && GvxSdk.HasNonLoopbackBindAddr(cfg.DynamicPortAddrs))
            {
                avail.Add(Cap.PortDynamicAny);
            }
            if (!locked)
            {
                avail.Add(Cap.PortAnyBind);
            }
        }
        if (!locked)
        {
            avail.Add(Cap.MountBind);
        }
        if (GvxSdk.SupportsBindAttach(HostFiles.Goos, locked, cfg.AllowBindAttach))
        {
            avail.Add(Cap.MountBindAttach);
        }
        if (GvxSdk.SupportsVolumeAttach(HostFiles.Goos, locked, cfg.AllowVolumeAttach))
        {
            avail.Add(Cap.MountVolumeAttach);
        }
        List<string> caps = ControlProtocol.FilterCapabilities(avail, cfg.ControlPolicy, cfg.ControlDisable);
        AddHttpProxyCapabilities(caps, cfg);
        return caps;
    }

    /// <summary>
    /// Serves gvx-ctrl/2 (and legacy v1 JSON checkpoint) requests on
    /// Config.ControlListener (or Config.CheckpointListener) until ct ends or
    /// Close runs (Go: ServeControl).
    /// </summary>
    public void ServeControl(CancellationToken ct)
    {
        NetListener? ln;
        bool hasBandwidth;
        Config cfg;
        lock (_mu)
        {
            if (_closing || _closed)
            {
                throw GvxSdk.ErrSandboxClosing;
            }
            ln = ControlListenerOf();
            cfg = _cfg;
            hasBandwidth = _bandwidth is not null;
        }
        if (ln is null)
        {
            throw GvxErrors.Errorf($"{GvxErrors.ErrInvalidConfig.Message}: Config.ControlListener is nil", GvxErrors.ErrInvalidConfig);
        }
        List<string> caps = ControlCapabilities();
        List<string>? features = null;
        if (hasBandwidth)
        {
            features = [ControlProtocol.FeatureNetQoS];
        }
        // Linux accepts on a locked-down listener as before the lockdown
        // (Go: lockedControlListener over hostlockdown.AcceptListener).
        var srv = new Server(ln, new ServerConfig
        {
            SandboxID = cfg.Name.Length == 0 ? "gvx-default" : cfg.Name,
            Token = cfg.ControlToken,
            Capabilities = caps,
            AllowFDs = caps.Contains(Cap.MountVolumeAttach) || caps.Contains(Cap.MountBindAttach),
            MaxConnections = (int)cfg.Tuning.Int(TuningKeys.ControlMaxConnections),
            MaxFrameBytes = (int)cfg.Tuning.Size(TuningKeys.ControlMaxFrameBytes),
            HandshakeTimeout = cfg.Tuning.Duration(TuningKeys.ControlHandshakeTimeout),
            Handler = this,
            Features = features,
        });
        lock (_mu)
        {
            if (_closing || _closed)
            {
                throw GvxSdk.ErrSandboxClosing;
            }
            _controlSrv = srv;
        }
        srv.Serve(ct);
    }

    /// <summary>
    /// Stops ServeControl, sends GOAWAY to active v2 connections, and waits
    /// until in-flight RPCs finish or ct ends (Go: ShutdownControl).
    /// </summary>
    public void ShutdownControl(CancellationToken ct)
    {
        Server? srv;
        lock (_mu)
        {
            srv = _controlSrv;
        }
        srv?.Shutdown(ct);
    }

    /// <summary>Serves a legacy v1 checkpoint request (Go: HandleLegacyCheckpoint).</summary>
    public void HandleLegacyCheckpoint(CancellationToken ctx, LegacyCheckpointRequest req)
    {
        if (CheckCheckpointDir(req.Dir) is { } err)
        {
            throw err;
        }
        Checkpoint(ctx, new CheckpointOptions { LeaveRunning = req.LeaveRunning });
    }

    /// <summary>Dispatches one v2 RPC stream (Go: HandleStream).</summary>
    public void HandleStream(CancellationToken ctx, GvxStream stream, RequestEnvelope req, int[]? fds)
    {
        if (req.Method != Method.MountAdd)
        {
            CloseUnusedFDs(fds);
            fds = null;
        }
        byte[]? p = req.Params;
        switch (req.Method)
        {
            case Method.Ping:
                HandlePing(stream);
                break;
            case Method.Inspect:
                HandleInspect(stream);
                break;
            case Method.Stats:
                HandleStats(ctx, stream, p);
                break;
            case Method.Events:
                HandleEvents(ctx, stream, p);
                break;
            case Method.Pause:
                HandlePause(ctx, stream, p);
                break;
            case Method.Unpause:
                HandleUnpause(ctx, stream);
                break;
            case Method.Stop:
                HandleStop(ctx, stream, p);
                break;
            case Method.Checkpoint:
                HandleCheckpoint(ctx, stream, p);
                break;
            case Method.CheckpointStream:
                HandleCheckpointStream(ctx, stream, p);
                break;
            case Method.ExecStart:
                HandleExecStart(ctx, stream, p);
                break;
            case Method.FSStat:
                HandleFSStat(ctx, stream, p);
                break;
            case Method.FSExport:
                HandleFSExport(ctx, stream, p);
                break;
            case Method.FSImport:
                HandleFSImport(ctx, stream, p);
                break;
            case Method.ResourceUpdate:
                HandleResourceUpdate(ctx, stream, p);
                break;
            case Method.PortList:
                HandlePortList(stream);
                break;
            case Method.PortAdd:
                HandlePortAdd(stream, p);
                break;
            case Method.PortRemove:
                HandlePortRemove(stream, p);
                break;
            case Method.NetDial:
                HandleNetDial(ctx, stream, p);
                break;
            case Method.NATPolicyGet:
                HandleNATPolicyGet(stream);
                break;
            case Method.NATPolicySet:
                HandleNATPolicySet(ctx, stream, p);
                break;
            case Method.HttpPolicyGet when _httpProxy is not null:
                HandleHttpPolicyGet(stream);
                break;
            case Method.HttpPolicySet when _httpProxy is not null:
                HandleHttpPolicySet(ctx, stream, p);
                break;
            case Method.UnixForward:
                HandleUnixForward(ctx, stream, p);
                break;
            case Method.UnixAccept:
                HandleUnixAccept(ctx, stream, p);
                break;
            case Method.MountList:
                HandleMountList(stream);
                break;
            case Method.MountAdd:
                HandleMountAdd(ctx, stream, p, fds);
                break;
            case Method.MountRemount:
                HandleMountRemount(ctx, stream, p);
                break;
            case Method.MountRemove:
                HandleMountRemove(ctx, stream, p);
                break;
            case Method.MountServe:
                HandleMountServe(ctx, stream, p);
                break;
            case Method.ProcList:
                HandleProcList(ctx, stream);
                break;
            case Method.ProcSignal:
                HandleProcSignal(ctx, stream, p);
                break;
            case Method.KernelLog:
                HandleKernelLog(ctx, stream, p);
                break;
            case Method.DebugLogLevel:
                HandleDebugLogLevel(stream, p);
                break;
            default:
                throw ControlErrors.New(ErrorCode.Unsupported, $"unknown control method {GoText.Quote(req.Method)}");
        }
    }

    // Go: closeUnusedFDs.
    private static void CloseUnusedFDs(int[]? fds)
    {
        foreach (int fd in fds ?? [])
        {
            if (fd >= 0)
            {
                _ = Gvx.Interop.Posix.Close(fd);
            }
        }
    }

    // Go: decodeParams.
    private static T DecodeParams<T>(byte[]? raw)
        where T : Gvx.Specs.GoStruct, new()
    {
        var dst = new T();
        if (raw is null || raw.Length == 0)
        {
            return dst;
        }
        if (ControlJson.Unmarshal(raw, dst) is { } err)
        {
            throw ControlErrors.New(ErrorCode.InvalidArgument, $"decode params: {err}");
        }
        return dst;
    }

    // The error of a canceled RPC context (Go: ctx.Err()).
    private static RunscException CtxErr() => ControlErrors.Wrap(ControlErrors.Canceled);

    // Go: activeKernelChecked. When the kernel is ready, Go's select may
    // also see runDone; the port takes the ready branch.
    private (KernelT K, ThreadGroup Tg) ActiveKernelChecked(CancellationToken ctx)
    {
        if (!_kernelReady.Task.IsCompleted)
        {
            try
            {
                System.Threading.Tasks.Task.WaitAny([_kernelReady.Task, _runDone.Task], ctx);
            }
            catch (OperationCanceledException)
            {
                throw CtxErr();
            }
            if (!_kernelReady.Task.IsCompleted)
            {
                throw ControlErrors.New(ErrorCode.SandboxExiting, "sandbox has exited");
            }
        }
        return ActiveKernelNowChecked();
    }

    // Go: activeKernelNow.
    private (KernelT K, ThreadGroup Tg) ActiveKernelNowChecked()
    {
        KernelT? k;
        lock (_mu)
        {
            k = _activeKernel;
        }
        if (k is null)
        {
            throw ControlErrors.New(ErrorCode.SandboxExiting, "sandbox is not running");
        }
        ThreadGroup tg = k.GlobalInit() ?? throw ControlErrors.New(ErrorCode.SandboxExiting, "sandbox init process has exited");
        return (k, tg);
    }

    // Go: guestRoot with its control errors.
    private (VirtualDentry Root, MountNamespace Mntns) GuestRootChecked(IContext sctx, KernelT k)
    {
        try
        {
            return GuestRoot(sctx, k);
        }
        catch (GvxException e)
        {
            throw ControlErrors.New(ErrorCode.SandboxExiting, e.Message);
        }
    }

    // Go: sandboxStateString.
    private string SandboxStateString()
    {
        while (true)
        {
            System.Threading.Tasks.Task? startDone;
            lock (_mu)
            {
                if (_closed || _kernelExited)
                {
                    return "exited";
                }
                if (_activeKernel is null)
                {
                    return _runDone.Task.IsCompleted ? "exited" : "starting";
                }
                startDone = _kernelStartDone;
                if (startDone is null || startDone.IsCompleted)
                {
                    return _userPaused ? "paused" : "running";
                }
            }
            startDone.Wait();
        }
    }

    // Go: mapControlErr.
    private static Exception MapControlErr(Exception err)
    {
        if (ControlErrors.As(err) is { } pe)
        {
            return new ProtoException(pe);
        }
        if (GvxErrors.Is(err, GvxErrors.ErrCheckpointExecActive))
        {
            return ControlErrors.New(ErrorCode.ExecActive, err.Message);
        }
        if (GvxErrors.Is(err, GvxErrors.ErrCheckpointEphemeralVolume) || GvxErrors.Is(err, GvxErrors.ErrCheckpointExtensionUnsupported))
        {
            return ControlErrors.New(ErrorCode.Unsupported, err.Message);
        }
        if (GvxErrors.Is(err, GvxSdk.ErrSandboxClosing))
        {
            return ControlErrors.New(ErrorCode.SandboxExiting, err.Message);
        }
        if (GvxErrors.Is(err, GvxErrors.ErrCheckpointRPCFSActive) || GvxErrors.Is(err, GvxErrors.ErrCheckpointNATTunnelActive))
        {
            return ControlErrors.New(ErrorCode.Busy, err.Message);
        }
        if (GvxErrors.Is(err, GvxErrors.ErrInvalidConfig))
        {
            return ControlErrors.New(ErrorCode.InvalidArgument, err.Message);
        }
        string msg = err.Message;
        if (msg.Contains("not found", StringComparison.Ordinal) || msg.Contains("no such", StringComparison.Ordinal))
        {
            return ControlErrors.New(ErrorCode.NotFound, msg);
        }
        return ControlErrors.New(ErrorCode.Internal, msg);
    }

    // Go: handleCheckpoint.
    private void HandleCheckpoint(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        CheckpointRequest req = DecodeParams<CheckpointRequest>(raw);
        try
        {
            CheckEphemeralCheckpointGuard();
            CheckExtensionCheckpointGuard();
        }
        catch (GvxException e)
        {
            throw MapControlErr(e);
        }
        if (CheckCheckpointDir(req.Dir) is { } derr)
        {
            throw derr;
        }
        try
        {
            Checkpoint(ctx, new CheckpointOptions { LeaveRunning = req.LeaveRunning, Force = req.Force });
        }
        catch (GvxException e)
        {
            throw MapControlErr(e);
        }
        stream.Reply(new Dictionary<string, object?> { ["ok"] = true });
    }

    // Go: handleCheckpointStream.
    private void HandleCheckpointStream(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        CheckpointStreamRequest req = DecodeParams<CheckpointStreamRequest>(raw);
        try
        {
            CheckpointCore(ctx, new CheckpointOptions { LeaveRunning = req.LeaveRunning, Force = req.Force }, (m, s, pm, p) =>
            {
                stream.SendResponse(new CheckpointStreamResponse
                {
                    Files = [GvxSdk.CheckpointManifestFileName, GvxSdk.CheckpointStateFileName, GvxSdk.CheckpointPagesMetaFileName, GvxSdk.CheckpointPagesFileName],
                });
                System.IO.Stream w = stream.ChannelWriter(ctx, Channel.Generic, req.Compress);
                try
                {
                    GvxSdk.WriteCheckpointTar(w, m, s, pm, p);
                }
                catch
                {
                    w.Dispose();
                    throw;
                }
                w.Dispose();
            });
        }
        catch (GvxException e)
        {
            throw MapControlErr(e);
        }
    }
}

public static partial class GvxSdk
{
    /// <summary>Go: supportsBindAttach.</summary>
    internal static bool SupportsBindAttach(string goos, bool locked, bool allowBindAttach)
    {
        if (goos is not ("darwin" or "linux" or "android"))
        {
            return false;
        }
        return !locked || allowBindAttach;
    }

    /// <summary>Go: supportsVolumeAttach.</summary>
    internal static bool SupportsVolumeAttach(string goos, bool locked, bool allowVolumeAttach)
    {
        if (goos == "darwin")
        {
            return true;
        }
        return goos is "linux" or "android" && (!locked || allowVolumeAttach);
    }
}
