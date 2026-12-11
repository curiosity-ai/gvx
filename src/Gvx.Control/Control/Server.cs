// Port of pkg/control/server/server.go: a urpc control server on a bound
// Unix domain socket.
//
// No objects are registered by default. Users register their own control
// receivers, as runsc/boot does.

using System.Diagnostics.CodeAnalysis;
using System.Text;
using System.Text.Json.Serialization.Metadata;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Urpc;
using ServerSocket = Gvx.Unet.ServerSocket;
using UnetSocket = Gvx.Unet.Socket;
using UrpcServer = Gvx.Urpc.Server;

namespace Gvx.Control;

/// <summary>A basic control server (Go: server.Server).</summary>
public sealed class Server
{
    // Our bound socket.
    private readonly ServerSocket _socket;

    // Our rpc server. ResetServer swaps it.
    private UrpcServer _server = new();

    // Waits for the accept loop to terminate.
    private Thread? _serving;

    /// <summary>Returns a new bound control server (Go: New).</summary>
    public Server(ServerSocket socket) => _socket = socket;

    /// <summary>The current rpc server. ResetServer replaces it.</summary>
    public UrpcServer RpcServer => Volatile.Read(ref _server);

    /// <summary>
    /// Resets the server, clearing all registered objects. It stops the old
    /// server asynchronously (Go: ResetServer).
    /// </summary>
    public void ResetServer()
    {
        UrpcServer old = Interlocked.Exchange(ref _server, new UrpcServer());
        new Thread(() => old.Stop(0)) { IsBackground = true, Name = "control-reset" }.Start();
    }

    /// <summary>Returns the file descriptor that the server is running on (Go: FD).</summary>
    public int FD() => _socket.FD();

    /// <summary>Waits for the main server thread to exit. Call it after StartServing (Go: Wait).</summary>
    public void Wait() => Volatile.Read(ref _serving)?.Join();

    /// <summary>
    /// Stops the server: closes the socket, waits for the accept loop, and
    /// stops the rpc server, which terminates clients safely and calls Stop
    /// callbacks of registered handlers. Call it only once (Go: Stop).
    /// </summary>
    public void Stop(long timeoutNs)
    {
        _socket.Close();
        Wait();
        RpcServer.Stop(timeoutNs);
    }

    /// <summary>
    /// Spawns the main service thread that handles incoming control requests.
    /// It does not block; call Wait to wait for it to exit (Go: StartServing).
    /// </summary>
    public void StartServing()
    {
        var t = new Thread(Serve) { IsBackground = true, Name = "control-server" };
        Volatile.Write(ref _serving, t);
        t.Start();
    }

    // Accepts clients and hands each to the current rpc server.
    private void Serve()
    {
        while (true)
        {
            if (_socket.Accept(out UnetSocket? conn) != Errno.NOERRNO)
            {
                return;
            }
            RpcServer.StartHandling(conn!);
        }
    }

    /// <summary>Registers a control interface with the server (Go: Register).</summary>
    [RequiresUnreferencedCode("Uses reflection to find methods and to serialize their types.")]
    [RequiresDynamicCode("Uses reflection-based JSON serialization.")]
    public void Register(object obj) => RpcServer.Register(obj);

    /// <summary>Registers one method with typed contracts (AOT-safe form of Register).</summary>
    public void Register<TArg, TResult>(string name, Func<TArg, TResult> fn, JsonTypeInfo<TArg> argInfo, JsonTypeInfo<TResult> resultInfo, Func<TArg> zeroArg) =>
        RpcServer.Register(name, fn, argInfo, resultInfo, zeroArg);

    /// <summary>Registers a method whose JSON contracts resolve on its first call.</summary>
    public void Register<TArg, TResult>(string name, Func<TArg, TResult> fn, Func<JsonTypeInfo<TArg>> argInfo, Func<JsonTypeInfo<TResult>> resultInfo, Func<TArg> zeroArg) =>
        RpcServer.Register(name, fn, argInfo, resultInfo, zeroArg);

    /// <summary>
    /// Creates a control server bound to fd. It has no registered interfaces
    /// and does not serve until StartServing (Go: CreateFromFD).
    /// </summary>
    public static Server CreateFromFD(int fd)
    {
        Errno e = ServerSocket.NewServerSocket(fd, out ServerSocket? socket);
        if (e != Errno.NOERRNO)
        {
            throw new UrpcException(Unet.Unet.Message(e), e);
        }
        return new Server(socket!);
    }

    /// <summary>
    /// Creates a control server on a Unix socket with the given address,
    /// which must be unique; a leading NUL makes it abstract (Go: Create).
    /// </summary>
    public static Server Create(string addr) => CreateFromFD(CreateSocket(addr));

    /// <summary>
    /// Creates a bound and listening socket for a control server without
    /// starting the server, and returns its fd (Go: CreateSocket). A path of
    /// UNIX_PATH_MAX bytes or more is shortened through /proc/self/fd.
    /// Errors throw <see cref="UrpcException"/> with Go's text.
    /// </summary>
    public static int CreateSocket(string addr)
    {
        if (addr[0] != 0 && Encoding.UTF8.GetByteCount(addr) >= Gvx.Abi.Linux.UnixPathMax)
        {
            // This is not an abstract socket path. bind fails when the path
            // is UNIX_PATH_MAX bytes or longer, so open the parent and
            // shorten the path through procfs.
            string dir = GoPath.Dir(addr);
            int dirFD = Posix.Open(Encoding.UTF8.GetBytes(dir + "\0"), Gvx.Abi.Linux.O_DIRECTORY, 0);
            if (dirFD < 0)
            {
                throw new UrpcException($"failed to open parent directory of {GoText.Quote(addr)}", (Errno)(-dirFD));
            }
            try
            {
                string name = GoPath.Base(addr);
                addr = $"/proc/self/fd/{dirFD}/{name}";
                if (Encoding.UTF8.GetByteCount(addr) >= Gvx.Abi.Linux.UnixPathMax)
                {
                    throw new UrpcException($"socket name {GoText.Quote(name)} is too long, use a shorter name");
                }
                return BindAndRelease(addr);
            }
            finally
            {
                Posix.Close(dirFD);
            }
        }
        return BindAndRelease(addr);
    }

    private static int BindAndRelease(string addr)
    {
        Errno e = ServerSocket.BindAndListen(addr, false, out ServerSocket? socket);
        if (e == Errno.NOERRNO)
        {
            e = socket!.Release(out int fd);
            if (e == Errno.NOERRNO)
            {
                return fd;
            }
        }
        throw new UrpcException(Unet.Unet.Message(e), e);
    }
}
