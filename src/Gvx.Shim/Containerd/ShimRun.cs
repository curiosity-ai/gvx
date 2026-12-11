// Port of containerd/v2 pkg/shim/shim.go, shim_unix.go, and shim_linux.go:
// the shim binary's command line (start, delete, -info, -v) and its ttRPC
// serving loop, with the plugin registry reduced to the three plugins the
// runsc shim loads (shutdown, the event publisher, and the task service).
//
// The serving loop reaps only orphaned children on SIGCHLD
// (Reaper.ReapOrphans): every command the shim starts waits for its own pid.

using System.Runtime.InteropServices;
using System.Text;
using Google.Protobuf;
using Gvx.Containerd.Types.Proto;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Internal.Gvxshim;
using Gvx.Runsc;
using Gvx.Shim.Ttrpc;
using DeleteResponse = Gvx.Containerd.Runtime.Task.V3.Proto.DeleteResponse;

namespace Gvx.Containerd;

/// <summary>Shim start configuration from containerd (Go: StartOpts).</summary>
public readonly record struct StartOpts(string Address, string TTRPCAddress, bool Debug);

/// <summary>The JSON a shim prints on start (Go: BootstrapParams).</summary>
public readonly record struct BootstrapParams(long Version, string Address, string Protocol)
{
    /// <summary>Go's json.Marshal of the parameters.</summary>
    public string Json()
    {
        var sb = new StringBuilder("{\"version\":");
        sb.Append(Version).Append(",\"address\":");
        GoText.AppendJsonString(sb, Address);
        sb.Append(",\"protocol\":");
        GoText.AppendJsonString(sb, Protocol);
        return sb.Append('}').ToString();
    }
}

/// <summary>The exit of a stopped shim (Go: StopStatus).</summary>
public readonly record struct StopStatus(long Pid, long ExitStatus, Gvx.Time.GoTime ExitedAt);

/// <summary>Manages the shim process (Go: shim.Manager). Methods throw Go's errors.</summary>
public interface IManager
{
    string Name { get; }

    BootstrapParams Start(ShimContext ctx, string id, StartOpts opts);

    StopStatus Stop(ShimContext ctx, string id);

    RuntimeInfo Info(ShimContext ctx, Stream options);
}

/// <summary>Options of the shim binary (Go: Config).</summary>
public sealed class ShimConfig
{
    /// <summary>Do not become a child subreaper.</summary>
    public bool NoSubreaper;

    /// <summary>Do not reap children on SIGCHLD.</summary>
    public bool NoReaper;

    /// <summary>Do not send the log to the shim's log FIFO.</summary>
    public bool NoSetupLogger;
}

/// <summary>A service that registers itself on the shim's ttRPC server (Go: TTRPCService).</summary>
public interface ITTRPCService
{
    void RegisterTTRPC(Server server);
}

/// <summary>
/// Creates the shim's ttRPC service from the shim context, the event
/// publisher, and the shutdown service (Go: a TTRPCPlugin's InitFn).
/// </summary>
public delegate ITTRPCService TTRPCPluginInit(ShimContext ctx, IPublisher publisher, IShutdownService sd);

/// <summary>The registered ttRPC plugins (Go: the plugin registry, for TTRPCPlugin registrations).</summary>
public static class ShimPlugins
{
    private static readonly List<(string ID, TTRPCPluginInit Init)> s_plugins = [];

    /// <summary>Registers a ttRPC plugin (Go: registry.Register). Throws on a duplicate id, as Go panics.</summary>
    public static void Register(string id, TTRPCPluginInit init)
    {
        lock (s_plugins)
        {
            foreach ((string i, _) in s_plugins)
            {
                if (i == id)
                {
                    throw new InvalidOperationException($"plugin: id already registered: io.containerd.ttrpc.v1.{id}");
                }
            }
            s_plugins.Add((id, init));
        }
    }

    internal static (string ID, TTRPCPluginInit Init)[] All()
    {
        lock (s_plugins)
        {
            return [.. s_plugins];
        }
    }
}

/// <summary>Go: shim.Run and its helpers.</summary>
public static class ShimRun
{
    /// <summary>The containerd version a shim prints (Go: version.Version of containerd 2.1.5).</summary>
    public const string ContainerdVersion = "2.1.5+unknown";

    private const string TTRPCAddressEnv = "TTRPC_ADDRESS";

    private sealed class Flags
    {
        public readonly BoolValue Debug = new();
        public readonly BoolValue Version = new();
        public readonly BoolValue Info = new();
        public readonly StringValue Namespace = new();
        public readonly StringValue Id = new();
        public readonly StringValue Socket = new();
        public readonly StringValue DebugSocket = new();
        public readonly StringValue Bundle = new();
        public readonly StringValue Address = new();
        public readonly StringValue ContainerdBinary = new();
        public string Action = "";
    }

    /// <summary>
    /// Runs the shim and exits the process (Go: Run). A failure prints
    /// "name: error" to standard error, without a newline, and exits 1.
    /// </summary>
    public static void Run(IManager manager, ShimConfig? config = null)
    {
        int code = RunCode(manager, config ?? new ShimConfig());
        GoProcess.Exit(code);
    }

    /// <summary>Go: Run without the final exit: the exit status.</summary>
    public static int RunCode(IManager manager, ShimConfig config)
    {
        try
        {
            RunCore(manager, config);
            return 0;
        }
        catch (Exception e) when (e is not GoExitException && e is not OutOfMemoryException)
        {
            GoProcess.Stderr.Write($"{manager.Name}: {e.Message}");
            GoProcess.Stderr.Flush();
            return 1;
        }
    }

    // Go: parseFlags.
    private static Flags ParseFlags()
    {
        string[] args = GoProcess.Args;
        var f = new Flags();
        var fs = new FlagSet(args[0], ErrorHandling.ExitOnError);
        fs.BoolVar(f.Debug, "debug", false, "enable debug output in logs");
        fs.BoolVar(f.Version, "v", false, "show the shim version and exit");
        fs.BoolVar(f.Info, "info", false, "get the option protobuf from stdin, print the shim info protobuf to stdout, and exit");
        fs.StringVar(f.Namespace, "namespace", "", "namespace that owns the shim");
        fs.StringVar(f.Id, "id", "", "id of the task");
        fs.StringVar(f.Socket, "socket", "", "socket path to serve");
        fs.StringVar(f.DebugSocket, "debug-socket", "", "debug socket path to serve");
        fs.StringVar(f.Bundle, "bundle", "", "path to the bundle if not workdir");
        fs.StringVar(f.Address, "address", "", "grpc address back to main containerd");
        fs.StringVar(f.ContainerdBinary, "publish-binary", "",
            $"path to publish binary (used for publishing events), but {args[0]} will ignore this flag, please use the {TTRPCAddressEnv} env");
        fs.Parse(args[1..]);
        f.Action = fs.Arg(0);
        Gvx.Shim.V1.ShimFlags.Id = f.Id.Value;
        return f;
    }

    private static void RunCore(IManager manager, ShimConfig config)
    {
        Flags f = ParseFlags();
        if (f.Version.Value)
        {
            TextWriter o = GoProcess.Stdout;
            o.Write($"{GoPath.Base(GoProcess.Args[0])}:\n");
            o.Write($"  Version:  {ContainerdVersion}\n");
            o.Write("  Revision: \n");
            o.Write($"  Go version: {RuntimeInformation.FrameworkDescription}\n");
            o.Write("\n");
            o.Flush();
            return;
        }
        if (f.Info.Value)
        {
            RuntimeInfo info = manager.Info(ShimContext.Background, GoProcess.Stdin);
            WriteStdout(info.ToByteArray());
            return;
        }
        if (f.Namespace.Value.Length == 0)
        {
            throw new RunscException("shim namespace cannot be empty");
        }
        SignalLoop signals = SignalLoop.Setup(config);
        if (!config.NoSubreaper)
        {
            long r = Posix.Prctl(36 /* PR_SET_CHILD_SUBREAPER */, 1, 0, 0, 0);
            if (r < 0)
            {
                throw new GoSyscallError(HostErrno.FromResult(r));
            }
        }
        string ttrpcAddress = Environment.GetEnvironmentVariable(TTRPCAddressEnv) ?? "";
        ShimContext nsCtx = ShimContext.WithNamespace(ShimContext.Background, f.Namespace.Value);
        var sd = new ShutdownService(nsCtx, out ShimContext ctx);
        try
        {
            switch (f.Action)
            {
                case "delete":
                {
                    var reaper = new Thread(() => signals.Reap(ctx)) { IsBackground = true, Name = "shim-reap" };
                    reaper.Start();
                    StopStatus ss = manager.Stop(ctx, f.Id.Value);
                    var resp = new DeleteResponse
                    {
                        Pid = (uint)ss.Pid,
                        ExitStatus = (uint)ss.ExitStatus,
                        ExitedAt = new Google.Protobuf.WellKnownTypes.Timestamp { Seconds = ss.ExitedAt.Unix(), Nanos = (int)ss.ExitedAt.Nanosecond() },
                    };
                    WriteStdout(resp.ToByteArray());
                    return;
                }
                case "start":
                {
                    var opts = new StartOpts(f.Address.Value, ttrpcAddress, f.Debug.Value);
                    BootstrapParams p = manager.Start(ctx, f.Id.Value, opts);
                    WriteStdout(Encoding.UTF8.GetBytes(p.Json()));
                    return;
                }
            }
            if (!config.NoSetupLogger)
            {
                SetLogger(ctx, f.Debug.Value);
            }
            Serve(ctx, sd, f, signals, ttrpcAddress);
        }
        finally
        {
            sd.Shutdown();
        }
    }

    private static void WriteStdout(byte[] data)
    {
        using Stream o = System.Console.OpenStandardOutput();
        o.Write(data);
        o.Flush();
    }

    // Go: setLogger: text format, debug level with -debug, output to the "log" FIFO.
    private static void SetLogger(ShimContext ctx, bool debug)
    {
        Log.SetLevel(debug ? LogLevel.Debug : LogLevel.Info);
        OpenFifoDup2("log", 0x1 /* O_WRONLY */, 2);
    }

    // Go: fifo.OpenFifoDup2 for an existing FIFO: open it, then dup2 it over fd.
    private static void OpenFifoDup2(string fn, int flag, int fd)
    {
        Errno se = GoOs.TryStat(fn, out _);
        if (se != Errno.NOERRNO)
        {
            throw new GoPathError("stat", fn, se);
        }
        int f;
        while (true)
        {
            f = Posix.Open(GoOs.CString(fn), flag | 0x80000 /* O_CLOEXEC */, 0);
            if (f >= 0 || HostErrno.FromResult(f) != Errno.EINTR)
            {
                break;
            }
        }
        if (f < 0)
        {
            throw new GoPathError("open", fn, HostErrno.FromResult(f));
        }
        int r = Posix.Dup2(f, fd);
        Posix.Close(f);
        if (r < 0)
        {
            throw new RunscException($"failed to dup2 fifo: {HostErrno.FromResult(r).HostMessage()}");
        }
    }

    private static void Serve(ShimContext ctx, ShutdownService sd, Flags f, SignalLoop signals, string ttrpcAddress)
    {
        // Go: the publisher and the plugin graph (shutdown, publisher, ttRPC plugins).
        RemoteEventsPublisher publisher = RemoteEventsPublisher.New(ttrpcAddress);
        var services = new List<ITTRPCService>();
        foreach ((string id, TTRPCPluginInit init) in ShimPlugins.All())
        {
            Log.Debugf($"loading plugin io.containerd.ttrpc.v1.{id}");
            ITTRPCService svc;
            try
            {
                svc = init(ctx, publisher, sd);
            }
            catch (Exception e) when (e is RunscException or IOException or UnauthorizedAccessException)
            {
                throw new RunscException($"failed to load plugin io.containerd.ttrpc.v1.{id}: {e.Message}", e);
            }
            services.Add(svc);
        }
        if (services.Count == 0)
        {
            throw new RunscException("required that ttrpc service");
        }
        var server = new Server();
        foreach (ITTRPCService s in services)
        {
            s.RegisterTTRPC(server);
        }
        Exception? err = ServeLoop(ctx, sd, server, f, signals);
        string addressFlag = f.Address.Value;
        if (err is not null)
        {
            ShimUtil.CleanupSockets(ctx, f.Socket.Value, f.DebugSocket.Value, addressFlag, f.Id.Value);
            throw err;
        }
        ShimUtil.CleanupSockets(ctx, f.Socket.Value, f.DebugSocket.Value, addressFlag, f.Id.Value);
        if (!sd.Done.WaitHandle.WaitOne(TimeSpan.FromSeconds(5)))
        {
            throw new RunscException("shim shutdown timeout");
        }
    }

    // Go: serve. Returns the shutdown's error, or null for a clean shutdown.
    private static Exception? ServeLoop(ShimContext ctx, ShutdownService sd, Server server, Flags f, SignalLoop signals)
    {
        string path = Directory.GetCurrentDirectory();
        IListener l = ServeListener(f.Socket.Value, 3);
        var t = new Thread(() =>
        {
            try
            {
                server.Serve(l);
            }
            catch (ObjectDisposedException)
            {
            }
            catch (Exception e) when (e is IOException or RunscException or System.Net.Sockets.SocketException)
            {
                Log.Warningf($"containerd-shim: ttrpc server failure: {e.Message}");
                GoProcess.Exit(1);
            }
        })
        { IsBackground = true, Name = "shim-ttrpc" };
        t.Start();
        Log.Debugf($"shim serving, pid: {Environment.ProcessId}, path: {path}, namespace: {f.Namespace.Value}");
        signals.OnExit = sd.Shutdown;
        signals.Reap(ctx);
        // Go exits right after the shutdown and its scheduler has long sent
        // the reply of the Shutdown call by then; let replies in flight finish.
        using var drain = new CancellationTokenSource(TimeSpan.FromSeconds(1));
        server.Shutdown(drain.Token);
        return sd.Err;
    }

    // Go: serveListener: the inherited descriptor, or a new socket at path.
    private static IListener ServeListener(string path, int fd)
    {
        if (path.Length == 0)
        {
            // Go: net.FileListener dups the descriptor, close-on-exec.
            int nfd = Posix.Fcntl(fd, 1030 /* F_DUPFD_CLOEXEC */, 0);
            if (nfd < 0)
            {
                throw new RunscException($"file socket: {HostErrno.FromResult(nfd).HostMessage()}");
            }
            Posix.Close(fd);
            Log.Debugf($"serving api on socket [inherited from parent]");
            return new SameUserListener(new PollListener(nfd));
        }
        if (Encoding.UTF8.GetByteCount(path) > ShimUtil.SocketPathLimit)
        {
            throw new RunscException($"{GoText.Quote(path)}: unix socket path too long (> {ShimUtil.SocketPathLimit})");
        }
        int lfd = ShimUtil.Listen(path);
        Log.Debugf($"serving api on socket {path}");
        return new SameUserListener(new PollListener(lfd));
    }
}

/// <summary>
/// Drops connections from other users (Go: ttrpc.UnixSocketRequireSameUser,
/// the shim server's handshaker).
/// </summary>
internal sealed class SameUserListener(PollListener listener) : IListener
{
    private static readonly uint s_euid = (uint)Posix.Geteuid();
    private static readonly uint s_egid = (uint)Posix.Getegid();

    public IConnection Accept()
    {
        while (true)
        {
            System.Net.Sockets.Socket conn = listener.AcceptRaw();
            Span<byte> cred = stackalloc byte[12];
            int n;
            try
            {
                n = conn.GetRawSocketOption(1 /* SOL_SOCKET */, 17 /* SO_PEERCRED */, cred);
            }
            catch (System.Net.Sockets.SocketException)
            {
                n = 0;
            }
            // struct ucred { pid, uid, gid }.
            if (n < 12 || System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(cred[4..]) != s_euid ||
                System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(cred[8..]) != s_egid)
            {
                Log.Warningf($"ttrpc: refusing connection after handshake: ttrpc: invalid credentials: operation not permitted");
                conn.Dispose();
                continue;
            }
            return new SocketConnection(conn);
        }
    }

    public void Close() => listener.Close();
}

/// <summary>
/// The shim's signal handling (Go: setupSignals, reap, and
/// handleExitSignals): SIGCHLD reaps orphans, SIGINT and SIGTERM start the
/// shutdown, and SIGPIPE is ignored, as .NET ignores it.
/// </summary>
internal sealed class SignalLoop
{
    private readonly System.Threading.Channels.Channel<bool> _sigchld = System.Threading.Channels.Channel.CreateBounded<bool>(32);
    private readonly List<PosixSignalRegistration> _regs = [];
    private int _exitHandled;

    /// <summary>Starts the shutdown on the first SIGINT or SIGTERM once set.</summary>
    public Action? OnExit;

    public static SignalLoop Setup(ShimConfig config)
    {
        var l = new SignalLoop();
        l.Add(PosixSignal.SIGTERM);
        l.Add(PosixSignal.SIGINT);
        if (!config.NoReaper && !OperatingSystem.IsWindows())
        {
            l._regs.Add(PosixSignalRegistration.Create(PosixSignal.SIGCHLD, c =>
            {
                c.Cancel = false;
                l._sigchld.Writer.TryWrite(true);
            }));
        }
        return l;
    }

    private void Add(PosixSignal s)
    {
        _regs.Add(PosixSignalRegistration.Create(s, c =>
        {
            // Go: signal.Notify keeps the process alive; the shutdown ends it.
            c.Cancel = true;
            if (OnExit is { } exit && Interlocked.Exchange(ref _exitHandled, 1) == 0)
            {
                Log.Debugf($"Caught exit signal {s}");
                exit();
            }
        }));
    }

    /// <summary>Go: reap: reaps orphans on SIGCHLD until ctx ends.</summary>
    public void Reap(ShimContext ctx)
    {
        Log.Debugf($"starting signal loop");
        var reader = _sigchld.Reader;
        while (true)
        {
            var wait = reader.WaitToReadAsync(ctx.Token).AsTask();
            try
            {
                if (!wait.GetAwaiter().GetResult())
                {
                    return;
                }
            }
            catch (OperationCanceledException)
            {
                return;
            }
            while (reader.TryRead(out _))
            {
                Reaper.Default.ReapOrphans();
            }
        }
    }
}
