// Ports internal/gvxshim/lifecycle.go: the start action (prepare, launch
// the serving child, probe, publish), the serve action (endpoints, the ttRPC
// server, the stop server, the drain), and the rollback of a failed start.

using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Containerd.Runtime.Task.V3.Proto;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Runsc.Donation;
using Gvx.Shim.GoRunc;
using Gvx.Shim.Ttrpc;

namespace Gvx.Internal.Gvxshim;

/// <summary>How the process ends (Go: processExit).</summary>
public sealed class ProcessExit
{
    public int Code;

    /// <summary>The lifetime lease, kept open until the process exits.</summary>
    public OwnedLock? RetainLease;
}

/// <summary>The start and serve actions of internal/gvxshim.</summary>
public static class ShimLifecycle
{
    /// <summary>listenerExitGrace: the time an accept loop gets to return after the drain deadline.</summary>
    public static readonly TimeSpan ListenerExitGrace = TimeSpan.FromSeconds(5);

    /// <summary>
    /// The command that runs this program again (Go: os.Executable), as a
    /// path and the arguments that come before the shim's own. Tests that
    /// host the shim in another program replace it.
    /// </summary>
    public static Func<(string Path, string[] Prefix)> SelfCommand { get; set; } = DefaultSelfCommand;

    private static (string Path, string[] Prefix) DefaultSelfCommand()
    {
        string exe = Environment.ProcessPath ?? throw new RunscException("executable path unavailable");
        // Under the dotnet host, the first command-line argument is the program's assembly.
        if (Path.GetFileNameWithoutExtension(exe) == "dotnet" && Environment.GetCommandLineArgs() is [{ Length: > 0 } dll, ..])
        {
            return (exe, [dll]);
        }
        return (exe, []);
    }

    private static GoFile[] Pipe()
    {
        if (OperatingSystem.IsWindows())
        {
            int err = Win32Shim.CreatePipe(out nint rh, out nint wh);
            if (err != 0)
            {
                throw new RunscException("pipe: " + Win32.ErrorText((uint)err));
            }
            return [new GoFile((int)rh, "|0", FileAccess.Read), new GoFile((int)wh, "|1", FileAccess.Write)];
        }
        int r = ShimAbi.Pipe(out int rfd, out int wfd);
        if (r < 0)
        {
            throw new GoSyscallError(Gvx.Host.HostErrno.FromResult(r));
        }
        return [new GoFile(rfd, "|0", FileAccess.Read), new GoFile(wfd, "|1", FileAccess.Write)];
    }

    /// <summary>Go: startInstance.</summary>
    public static void StartInstance(ShimContext ctx, InstanceIdentity identity, TimeSpan timeout, int output, string outputName)
    {
        HostPaths paths = Platform.OpenPaths(ctx, identity, create: true);
        Defer.Run(() =>
        {
            OwnedLock command = Platform.OpenLock(paths, lease: false);
            Defer.Run(() =>
            {
                try
                {
                    Platform.TryLock(command);
                }
                catch (RunscException e)
                {
                    throw ShimErrors.Wrapf("duplicate start", e);
                }
                Defer.Run(() => StartLocked(ctx, paths, identity, timeout, output, outputName), () => Platform.Unlock(command));
            }, command.Close);
        }, paths.Close);
    }

    private static void StartLocked(ShimContext ctx, HostPaths paths, InstanceIdentity identity, TimeSpan timeout, int output, string outputName)
    {
        paths.Revalidate(paths.Snapshot);
        (StateRecord? existing, _) = ShimState.ReadRecord(paths);
        if (existing is not null)
        {
            throw ShimErrors.Wrapf("cleanup required", ShimErrors.Conflict);
        }
        OwnedLock lease = Platform.OpenLock(paths, lease: true);
        try
        {
            Platform.TryLock(lease);
        }
        catch (RunscException e)
        {
            throw ShimErrors.Join(ShimErrors.Wrapf("duplicate start", e), lease.Close())!;
        }
        if (Defer.Combine(Platform.Unlock(lease), lease.Close()) is { } le)
        {
            throw le;
        }
        ShimState.RequireAbsent(paths.State, "diagnostics.log");
        Platform.PrepareEndpointDir(ctx, paths);
        byte[] generation = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        GoFile diagnostics;
        OwnedEntry logRef;
        try
        {
            (diagnostics, logRef) = Platform.CreateDiagnostics(paths);
        }
        catch (Exception e) when (Defer.IsGoError(e))
        {
            throw ShimErrors.Join(e, RemovePreparedDirectory(paths))!;
        }
        bool diagnosticsOpen = true;
        var prepared = new StateRecord
        {
            Version = 1,
            Phase = RecordPhase.Prepared,
            Identity = identity,
            Generation = Convert.ToHexStringLower(generation),
            Paths = paths.Snapshot.DeepCopy<PathSnapshot>(),
            Task = new EndpointRef { Address = paths.TaskAddress },
            Stop = new EndpointRef { Address = paths.StopAddress },
            Log = logRef,
        };
        OwnedEntry? recordFile = null;
        StateRecord cleanupRecord = prepared;
        IShimChild? child = null;
        bool started = false;
        bool success = false;
        var files = new List<GoFile>();
        Exception? result = null;
        try
        {
            recordFile = ShimState.PublishRecord(paths, prepared);
            (string exe, string[] prefix) = SelfCommand();
            GoFile[] config = Pipe();
            files.AddRange(config);
            GoFile[] report = Pipe();
            files.AddRange(report);
            ctx.ThrowIfDone();
            string[] args = [.. prefix, "-namespace", identity.Namespace, "-id", identity.ID, "-address", identity.ContainerdAddress, "-bundle", identity.Bundle,
                "-timeout", new Gvx.Time.Duration(timeout.Ticks * 100).ToString(), "serve"];
            if (OperatingSystem.IsWindows())
            {
                // configureChild: a detached process in its own process group, with no window.
                child = WinChildProcess.Start(exe, [exe, .. args], config[0].Fd, report[1].Fd, diagnostics.Fd, WinShimPlatform.ChildCreationFlags, hide: true);
            }
            else
            {
                // No context: the serve daemon outlives startInstance.
                var cmd = ExecCommand.CommandContext(CancellationToken.None, exe, args);
                cmd.Args[0] = exe;
                cmd.Stdin = config[0];
                cmd.Stdout = report[1];
                cmd.Stderr = diagnostics;
                cmd.SysProcAttr = new SysProcAttr { Setpgid = true };
                cmd.Start();
                child = new UnixShimChild(cmd);
            }
            started = true;
            config[0].Dispose();
            report[1].Dispose();
            BoundedStream.Run(ctx, config[1].Fd, config[1].Name, s => Gvxshim.WritePrivateFrame(s, new StartupConfig { Prepared = prepared }));
            config[1].Dispose();
            var bound = new BoundReport();
            BoundedStream.Run(ctx, report[0].Fd, report[0].Name, s => Gvxshim.ReadPrivateFrame(s, bound));
            if (bound.Error.Length != 0)
            {
                throw new RunscException($"serving child: {bound.Error}");
            }
            if (bound.PID != (uint)child.Pid || bound.PID == 0 || bound.Task.Address != paths.TaskAddress || bound.Stop.Address != paths.StopAddress)
            {
                throw ShimErrors.Wrap(ShimErrors.Conflict);
            }
            StateRecord ready = prepared.DeepCopy<StateRecord>();
            ready.Phase = RecordPhase.Ready;
            ready.ShimPID = bound.PID;
            ready.Task = bound.Task;
            ready.Stop = bound.Stop;
            Gvxshim.ValidateRecord(paths.View, ready, Gvxshim.HostIsWindows);
            VerifyBoundEndpoints(paths, ready);
            cleanupRecord = ready;
            ProbeReady(ctx, cleanupRecord);
            recordFile = ShimState.PublishRecord(paths, cleanupRecord);
            var bootstrap = new StringBuilder("{\"version\":3,\"address\":");
            GoText.AppendJsonString(bootstrap, paths.TaskAddress);
            bootstrap.Append(",\"protocol\":\"ttrpc\"}\n");
            byte[] data = Encoding.UTF8.GetBytes(bootstrap.ToString());
            diagnosticsOpen = false;
            diagnostics.Dispose();
            BoundedStream.Run(ctx, output, outputName, s => s.Write(data));
            report[0].Dispose();
            success = true;
        }
        catch (Exception e) when (Defer.IsGoError(e))
        {
            result = e;
        }
        foreach (GoFile f in files)
        {
            f.Dispose();
        }
        if (diagnosticsOpen)
        {
            diagnostics.Dispose();
        }
        if (!success)
        {
            if (started)
            {
                result = Defer.Combine(result, RollbackChild(child!, cleanupRecord, timeout));
            }
            if (recordFile is not null)
            {
                result = Defer.Combine(result, Platform.Try(() => ShimState.CleanTransient(paths, cleanupRecord, recordFile)));
            }
            else
            {
                result = Defer.Combine(result, Defer.Combine(Platform.TryRemoveOwned(paths.State, logRef), RemovePreparedDirectory(paths)));
            }
        }
        (child as IDisposable)?.Dispose();
        if (result is not null)
        {
            throw result;
        }
    }

    private static Exception? RemovePreparedDirectory(HostPaths paths)
    {
        if (paths.UnixEndpointDir is null)
        {
            return null;
        }
        return Platform.Try(() => Platform.RemoveEndpointDir(paths, paths.UnixEndpointDir.ID));
    }

    /// <summary>Go: verifyBoundEndpoints.</summary>
    public static void VerifyBoundEndpoints(HostPaths paths, StateRecord record)
    {
        paths.Revalidate(record.Paths);
        foreach (EndpointRef endpoint in new[] { record.Task, record.Stop })
        {
            if (endpoint.Socket is null)
            {
                continue;
            }
            OwnedEntry actual = Platform.InspectEntry(paths.UnixEndpointDir, endpoint.Socket.Name, EntryKind.Socket);
            if (!Platform.Same(actual, endpoint.Socket))
            {
                throw ShimErrors.Wrap(ShimErrors.Conflict);
            }
        }
    }

    /// <summary>Go: probeReady.</summary>
    public static void ProbeReady(ShimContext ctx, StateRecord record)
    {
        ShimConn conn = Platform.DialLocal(ctx, record.Task.Address);
        using var client = new Client(new DeadlineConnection(new DeadlineSocket(conn), ctx.DeadlineTimestamp));
        long timeout = ctx.HasDeadline ? (long)(ctx.Remaining.TotalNanoseconds) : 0;
        ConnectResponse response;
        try
        {
            response = client.Call("containerd.task.v3.Task", "Connect", new ConnectRequest { Id = record.Identity.ID }, ConnectResponse.Parser,
                [new(Service.NamespaceMetadata, record.Identity.Namespace), new(Service.StartupProbeMetadata, record.Generation)], timeout);
        }
        catch (Grpc.Core.RpcException e)
        {
            throw new RunscException(StatusText(e), e);
        }
        if (response.ShimPid != record.ShimPID || response.TaskPid != 0 || response.Version != Service.ControlVersion)
        {
            throw ShimErrors.Wrap(ShimErrors.Conflict);
        }
    }

    /// <summary>The text of a Go status error: "rpc error: code = X desc = Y".</summary>
    public static string StatusText(Grpc.Core.RpcException e) => $"rpc error: code = {CodeName(e.StatusCode)} desc = {e.Status.Detail}";

    private static string CodeName(Grpc.Core.StatusCode c) => c switch
    {
        Grpc.Core.StatusCode.OK => "OK",
        Grpc.Core.StatusCode.Cancelled => "Canceled",
        _ => c.ToString(),
    };

    /// <summary>Go: rollbackChild. Returns the error, or null.</summary>
    public static Exception? RollbackChild(ExecCommand child, StateRecord record, TimeSpan timeout) =>
        RollbackChild(new UnixShimChild(child), record, timeout);

    /// <summary>Go: rollbackChild over a Unix or Windows child.</summary>
    public static Exception? RollbackChild(IShimChild child, StateRecord record, TimeSpan timeout)
    {
        using ShimContext ctx = ShimContext.WithTimeout(ShimContext.Background, timeout);
        Platform.Try(() => ShimState.RequestIndependentStop(ctx, record));
        var exited = new ManualResetEventSlim();
        var t = new Thread(() =>
        {
            child.Wait();
            exited.Set();
        }) { IsBackground = true, Name = "gvxshim-rollback-wait" };
        t.Start();
        if (WaitHandle.WaitAny([exited.WaitHandle, ctx.Token.WaitHandle]) == 0)
        {
            return null;
        }
        if (exited.IsSet)
        {
            return null;
        }
        Exception? killErr = child.Kill();
        exited.Wait();
        return killErr;
    }

    /// <summary>Go: serveInstance.</summary>
    public static ProcessExit ServeInstance(ShimContext startup, InstanceIdentity identity, TimeSpan timeout, int input, int reportOutput, out Exception? result)
    {
        var exit = new ProcessExit();
        using var signals = new ManualResetEventSlim();
        using PosixSignalRegistration sigint = PosixSignalRegistration.Create(PosixSignal.SIGINT, c =>
        {
            c.Cancel = true;
            signals.Set();
        });
        using PosixSignalRegistration sigterm = PosixSignalRegistration.Create(PosixSignal.SIGTERM, c =>
        {
            c.Cancel = true;
            signals.Set();
        });
        result = null;
        try
        {
            var config = new StartupConfig();
            BoundedStream.Run(startup, input, "/dev/stdin", s => Gvxshim.ReadPrivateFrame(s, config));
            if (Platform.CloseFd(input) is { } ce)
            {
                throw ce;
            }
            HostPaths paths = Platform.OpenPaths(startup, identity, create: false);
            Defer.Run(() => ServeWithPaths(startup, identity, timeout, reportOutput, config, paths, exit, signals), paths.Close);
        }
        catch (Exception e) when (Defer.IsGoError(e))
        {
            result = e;
        }
        return exit;
    }

    private static void ServeWithPaths(ShimContext startup, InstanceIdentity identity, TimeSpan timeout, int reportOutput, StartupConfig config, HostPaths paths, ProcessExit exit, ManualResetEventSlim signals)
    {
        Gvxshim.ValidateRecord(paths.View, config.Prepared, Gvxshim.HostIsWindows);
        if (config.Prepared.Phase != RecordPhase.Prepared)
        {
            throw ShimErrors.Wrap(ShimErrors.InvalidState);
        }
        paths.Revalidate(config.Prepared.Paths);
        (StateRecord? record, _) = ShimState.ReadRecord(paths);
        if (record is null || !record.DeepEquals(config.Prepared))
        {
            throw ShimErrors.Wrap(ShimErrors.Conflict);
        }
        OwnedLock lease = Platform.OpenLock(paths, lease: true);
        try
        {
            Platform.TryLock(lease);
        }
        catch (Exception e) when (Defer.IsGoError(e))
        {
            throw ShimErrors.Join(e, lease.Close())!;
        }
        exit.RetainLease = lease;
        OwnedEndpoint? taskOwned = null, stopOwned = null;
        Defer.Run(() =>
        {
            taskOwned = Platform.ListenLocal(startup, paths, stop: false);
            stopOwned = Platform.ListenLocal(startup, paths, stop: true);
            using var logContext = new CancellationTokenSource();
            LogOutput log = OperatingSystem.IsWindows()
                ? WinLogSink.OpenLog(logContext.Token, paths, config.Prepared.Log, timeout)
                : UnixLogSink.OpenLog(logContext.Token, paths, config.Prepared.Log, timeout);
            ControlState? state = null;
            Defer.Run(() =>
            {
                DateTime handoffDeadline = DateTime.UtcNow + timeout;
                state = new ControlState(handoffDeadline, timeout);
                Serve(startup, identity, timeout, reportOutput, config, (IShimListener)taskOwned.Listener, (IShimListener)stopOwned.Listener, taskOwned.Ref, stopOwned.Ref, state, handoffDeadline, signals);
            }, () =>
            {
                DateTime deadline = DateTime.UtcNow + timeout;
                if (state is not null && state.DrainDeadline() is (DateTime drain, true))
                {
                    deadline = drain;
                }
                using ShimContext ctx = ShimContext.WithDeadline(ShimContext.Background, deadline);
                return log.Close(ctx);
            });
        }, () =>
        {
            Exception? result = null;
            if (taskOwned is not null)
            {
                result = Defer.Combine(result, CloseListener(taskOwned.Listener));
                if (taskOwned.Ref.Socket is not null)
                {
                    result = Defer.Combine(result, Platform.TryRemoveOwned(paths.UnixEndpointDir, taskOwned.Ref.Socket));
                }
            }
            if (stopOwned is not null)
            {
                result = Defer.Combine(result, CloseListener(stopOwned.Listener));
                if (stopOwned.Ref.Socket is not null)
                {
                    result = Defer.Combine(result, Platform.TryRemoveOwned(paths.UnixEndpointDir, stopOwned.Ref.Socket));
                }
            }
            if (paths.UnixEndpointDir is not null)
            {
                result = Defer.Combine(result, Platform.Try(() => Platform.RemoveEndpointDir(paths, paths.UnixEndpointDir.ID)));
            }
            return result;
        });
    }

    private static Exception? CloseListener(IListener listener) => Platform.Try(listener.Close);

    private static void Serve(ShimContext startup, InstanceIdentity identity, TimeSpan timeout, int reportOutput, StartupConfig config,
        IShimListener taskListener, IShimListener stopListener, EndpointRef taskRef, EndpointRef stopRef, ControlState state, DateTime handoffDeadline, ManualResetEventSlim signals)
    {
        var service = Service.Create(identity, config.Prepared.Generation, (uint)Environment.ProcessId, state, Gvxshim.HostIsWindows);
        var server = new Server();
        service.Register(server);
        var transport = new TaskTransport(taskListener, state);
        byte[] token = Gvxshim.DecodeGeneration(config.Prepared.Generation);
        var stops = new StopServer(stopListener, state, token, timeout);
        Exception? servedErr = null;
        var served = new ManualResetEventSlim();
        var serving = new Thread(() =>
        {
            try
            {
                server.Serve(transport);
            }
            catch (Exception e)
            {
                servedErr = e;
            }
            if (!state.Stopping)
            {
                state.RequestStop();
            }
            served.Set();
        }) { IsBackground = true, Name = "gvxshim-serve" };
        serving.Start();
        using var lifetimeDone = new ManualResetEventSlim();
        var lifetime = new Thread(() =>
        {
            TimeSpan wait = handoffDeadline - DateTime.UtcNow;
            int first = WaitHandle.WaitAny([state.Attached, signals.WaitHandle, state.StopRequested.WaitHandle, lifetimeDone.WaitHandle],
                wait < TimeSpan.Zero ? TimeSpan.Zero : wait);
            switch (first)
            {
                case WaitHandle.WaitTimeout:
                    state.ExpireHandoff();
                    break;
                case 0:
                    break;
                case 1:
                    state.RequestStop();
                    return;
                default:
                    return;
            }
            if (WaitHandle.WaitAny([signals.WaitHandle, state.StopRequested.WaitHandle, lifetimeDone.WaitHandle]) == 0)
            {
                state.RequestStop();
            }
        }) { IsBackground = true, Name = "gvxshim-lifetime" };
        lifetime.Start();
        Exception? result = null;
        try
        {
            var report = new BoundReport { PID = (uint)Environment.ProcessId, Task = taskRef, Stop = stopRef };
            try
            {
                BoundedStream.Run(startup, reportOutput, "/dev/stdout", s => Gvxshim.WritePrivateFrame(s, report));
            }
            catch (Exception e) when (Defer.IsGoError(e))
            {
                state.RequestStop();
                result = e;
            }
            if (Platform.CloseFd(reportOutput) is { } ce)
            {
                state.RequestStop();
                result = Defer.Combine(result, ce);
            }
            state.StopRequested.WaitHandle.WaitOne();
            (DateTime deadline, _) = state.DrainDeadline();
            using ShimContext drain = ShimContext.WithDeadline(ShimContext.Background, deadline);
            result = Defer.Combine(result, CloseListener(transport));
            Exception? barrierErr = DrainServer(drain, state, server, transport);
            transport.CloseConnections();
            server.Close();
            result = Defer.Combine(result, barrierErr);
            if (WaitHandle.WaitAny([served.WaitHandle, drain.Token.WaitHandle]) != 0 && !served.IsSet)
            {
                // A listener that cannot close leaves Serve in Accept.
                if (!served.Wait(ListenerExitGrace))
                {
                    servedErr = ShimErrors.Wrap(ShimErrors.ListenerStuck);
                }
            }
            if (servedErr is not null && !IsClosedError(servedErr))
            {
                result = Defer.Combine(result, servedErr);
            }
            result = Defer.Combine(result, stops.Close(drain));
        }
        finally
        {
            lifetimeDone.Set();
            lifetime.Join();
        }
        if (result is not null)
        {
            throw result;
        }
    }

    private static bool IsClosedError(Exception e) =>
        e is ObjectDisposedException or SocketException { SocketErrorCode: SocketError.OperationAborted or SocketError.Interrupted or SocketError.InvalidArgument or SocketError.Shutdown };

    /// <summary>
    /// Go: drainServer. Waits until every counted shutdown response is on the
    /// wire and every connection that carried bytes is closed by its peer or
    /// by the grace time. Returns the error, or null.
    /// </summary>
    public static Exception? DrainServer(ShimContext ctx, ControlState state, Server server, TaskTransport transport)
    {
        if (!state.WaitAndSeal(ctx.Token))
        {
            return ctx.Err() ?? ShimContext.Canceled;
        }
        if (!server.Shutdown(ctx.Token))
        {
            return ctx.Err() ?? ShimContext.Canceled;
        }
        transport.AwaitConnections(ctx);
        return null;
    }
}

/// <summary>A ttRPC connection over a deadline socket.</summary>
internal sealed class DeadlineConnection : IConnection
{
    private readonly DeadlineSocket _s;

    public DeadlineConnection(DeadlineSocket s, long deadline)
    {
        _s = s;
        _s.SetDeadline(deadline);
    }

    public int Read(Span<byte> p) => _s.Read(p);

    public void Write(ReadOnlySpan<byte> p) => _s.Write(p);

    public void Close() => _s.Close();
}
