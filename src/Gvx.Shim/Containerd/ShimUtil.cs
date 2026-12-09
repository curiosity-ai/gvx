// Port of containerd/v2 pkg/shim/util.go and util_unix.go (the parts the
// runsc shim uses), with pkg/atomicfile and pkg/sys/oom_linux.go.
//
// Sockets are raw descriptors, not System.Net.Sockets listeners: a .NET
// Socket bound to a path deletes the file when disposed, and the starting
// process hands its listener to the shim it forks and then exits.

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Internal.Gvxshim;
using Gvx.Runsc;

namespace Gvx.Containerd;

/// <summary>A failed socket call of net.Listen or net.Dial (Go: *net.OpError).</summary>
public sealed class NetOpError(string op, string addr, string syscall, Errno err)
    : RunscException($"{op} unix {addr}: {syscall}: {err.HostMessage()}")
{
    /// <summary>The operation, "listen" or "dial".</summary>
    public string Op { get; } = op;

    /// <summary>The errno of the failed system call.</summary>
    public Errno Err { get; } = err;
}

/// <summary>Go: package shim's socket, pid file, and address helpers.</summary>
public static class ShimUtil
{
    /// <summary>The containerd state directory (Go: defaults.DefaultStateDir).</summary>
    public const string DefaultStateDir = "/run/containerd";

    private const int AtFdcwd = -100;

    /// <summary>Go: socketPathLimit.</summary>
    public const int SocketPathLimit = 106;

    /// <summary>Go: ErrNoAddress.</summary>
    public static readonly RunscException ErrNoAddress = new("no shim address");

    /// <summary>The root of shim sockets (Go: socketRoot joined with "s"); tests may move it.</summary>
    internal static string SocketRoot = DefaultStateDir;

    /// <summary>
    /// The shim socket address for a containerd address, namespace, and id:
    /// the SHA-256 of the joined path under the socket root (Go: SocketAddress).
    /// </summary>
    public static string SocketAddress(ShimContext ctx, string socketPath, string id, bool debug)
    {
        string ns = Namespaces.NamespaceRequired(ctx);
        string path = GoPath.Join(socketPath, ns, id);
        if (debug)
        {
            path = GoPath.Join(path, "debug");
        }
        byte[] d = SHA256.HashData(Encoding.UTF8.GetBytes(path));
        return $"unix://{GoPath.Join(SocketRoot, "s")}/{Convert.ToHexStringLower(d)}";
    }

    // Go: socket.isAbstract.
    private static bool IsAbstract(string address) => !address.StartsWith("unix://", StringComparison.Ordinal);

    // Go: socket.path. An abstract name starts with NUL.
    private static string SocketPath(string address) =>
        IsAbstract(address) ? "\0" + address : address["unix://".Length..];

    // UnixSocket takes '@' for an abstract name.
    private static string Sockaddr(string path) => path.StartsWith('\0') ? "@" + path[1..] : path;

    /// <summary>
    /// Creates the listening socket of address, its directory with mode 0600
    /// first, and sets the socket file to 0600 (Go: NewSocket). Returns the
    /// close-on-exec descriptor. Throws Go's errors.
    /// </summary>
    public static int NewSocket(string address)
    {
        string path = SocketPath(address);
        bool isAbstract = IsAbstract(address);
        const uint perm = 0x180; // 0600
        if (!isAbstract)
        {
            try
            {
                GoOs.MkdirAll(GoPath.Dir(path), perm);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"mkdir failed for {path}: {e.Message}", e);
            }
        }
        int fd = Listen(path);
        if (!isAbstract)
        {
            int r = Posix.ChmodPath(GoOs.CString(path), perm);
            if (r < 0)
            {
                var e = new GoPathError("chmod", path, HostErrno.FromResult(r));
                Posix.Unlinkat(AtFdcwd, GoOs.CString(path), 0);
                Posix.Close(fd);
                throw new RunscException($"chmod failed for {path}: {e.Message}", e);
            }
        }
        return fd;
    }

    /// <summary>Go: net.Listen("unix", path). Throws <see cref="NetOpError"/>.</summary>
    public static int Listen(string path)
    {
        int e = UnixSocket.Socket(false, out int fd);
        if (e != 0)
        {
            throw new NetOpError("listen", path, "socket", HostErrno.FromHost(e));
        }
        e = UnixSocket.Bind(fd, Sockaddr(path));
        if (e == 0)
        {
            e = UnixSocket.Listen(fd, ListenBacklog());
            if (e != 0)
            {
                UnixSocket.Close(fd);
                throw new NetOpError("listen", path, "listen", HostErrno.FromHost(e));
            }
            return fd;
        }
        UnixSocket.Close(fd);
        throw new NetOpError("listen", path, "bind", HostErrno.FromHost(e));
    }

    // Go: maxListenerBacklog reads somaxconn, capped at 65535.
    private static int ListenBacklog()
    {
        try
        {
            string s = File.ReadAllText("/proc/sys/net/core/somaxconn").Trim();
            if (int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out int n) && n > 0)
            {
                return Math.Min(n, 65535);
            }
        }
        catch (IOException)
        {
        }
        return 4096;
    }

    /// <summary>Removes the socket file of a path address (Go: RemoveSocket). Throws the os.Remove error.</summary>
    public static void RemoveSocket(string address)
    {
        if (IsAbstract(address))
        {
            return;
        }
        string path = SocketPath(address);
        int r = Posix.Unlinkat(AtFdcwd, GoOs.CString(path), 0);
        if (r < 0)
        {
            Errno err = HostErrno.FromResult(r);
            if (err == Errno.EISDIR)
            {
                r = Posix.Unlinkat(AtFdcwd, GoOs.CString(path), 0x200 /* AT_REMOVEDIR */);
                if (r >= 0)
                {
                    return;
                }
            }
            throw new GoPathError("remove", path, err);
        }
    }

    /// <summary>RemoveSocket with the error ignored.</summary>
    public static void TryRemoveSocket(string address)
    {
        try
        {
            RemoveSocket(address);
        }
        catch (IOException)
        {
        }
    }

    /// <summary>Whether e is a listen failure with EADDRINUSE (Go: SocketEaddrinuse).</summary>
    public static bool SocketEaddrinuse(Exception e) => e is NetOpError { Op: "listen", Err: Errno.EADDRINUSE };

    /// <summary>
    /// Connects to a shim address (Go: AnonDialer). Unix paths and abstract
    /// names only: vsock addresses fail with "unsupported protocol". Returns
    /// the connected descriptor; throws <see cref="NetOpError"/>.
    /// </summary>
    public static int AnonDialer(string address, TimeSpan timeout)
    {
        int sep = address.IndexOf("://", StringComparison.Ordinal);
        if (sep >= 0)
        {
            string proto = address[..sep];
            if (proto != "unix")
            {
                throw new RunscException($"unsupported protocol: {proto}");
            }
        }
        string path = SocketPath(address);
        int e = UnixSocket.Socket(false, out int fd);
        if (e != 0)
        {
            throw new NetOpError("dial", path, "socket", HostErrno.FromHost(e));
        }
        _ = timeout; // A local connect does not wait.
        e = UnixSocket.Connect(fd, Sockaddr(path));
        if (e != 0)
        {
            UnixSocket.Close(fd);
            throw new NetOpError("dial", path, "connect", HostErrno.FromHost(e));
        }
        return fd;
    }

    /// <summary>Whether the socket at address accepts connections (Go: CanConnect).</summary>
    public static bool CanConnect(string address)
    {
        try
        {
            int fd = AnonDialer(address, TimeSpan.FromMilliseconds(100));
            UnixSocket.Close(fd);
            return true;
        }
        catch (RunscException)
        {
            return false;
        }
    }

    /// <summary>
    /// Writes pid to path through a temporary file renamed over it, mode
    /// 0644 (Go: WritePidFile with atomicfile). Throws Go's errors.
    /// </summary>
    public static void WritePidFile(string path, long pid) =>
        WriteAtomic(Path.GetFullPath(path), Encoding.ASCII.GetBytes(pid.ToString(CultureInfo.InvariantCulture)), 0x1a4 /* 0644 */);

    // Go: atomicfile.New, Write, and Close.
    private static void WriteAtomic(string name, ReadOnlySpan<byte> data, uint mode)
    {
        string dir = GoPath.Dir(name);
        string tmp;
        int fd;
        while (true)
        {
            tmp = GoPath.Join(dir, ((uint)Random.Shared.Next()).ToString(CultureInfo.InvariantCulture));
            fd = Posix.Open(GoOs.CString(tmp), 0x2 | 0x40 | 0x80 | 0x80000 /* O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC */, 0x180);
            if (fd >= 0)
            {
                break;
            }
            Errno err = HostErrno.FromResult(fd);
            if (err != Errno.EEXIST)
            {
                throw new RunscException($"failed to create temp file: {new GoPathError("open", tmp, err).Message}");
            }
        }
        bool ok = false;
        try
        {
            int r = Posix.Fchmod(fd, mode);
            if (r < 0)
            {
                throw new RunscException($"failed to change temp file permissions: {new GoPathError("chmod", tmp, HostErrno.FromResult(r)).Message}");
            }
            GoOs.WriteAll(fd, tmp, data);
            r = Posix.Fsync(fd);
            if (r < 0)
            {
                throw new RunscException($"failed to sync temp file {GoText.Quote(tmp)}: {new GoPathError("sync", tmp, HostErrno.FromResult(r)).Message}");
            }
            Posix.Close(fd);
            fd = -1;
            r = Posix.Renameat2(AtFdcwd, GoOs.CString(tmp), AtFdcwd, GoOs.CString(name), 0);
            if (r < 0)
            {
                throw new RunscException($"failed to rename {GoText.Quote(tmp)} to {GoText.Quote(name)}: rename {tmp} {name}: {HostErrno.FromResult(r).HostMessage()}");
            }
            ok = true;
        }
        finally
        {
            if (fd >= 0)
            {
                Posix.Close(fd);
            }
            if (!ok)
            {
                Posix.Unlinkat(AtFdcwd, GoOs.CString(tmp), 0);
            }
        }
    }

    /// <summary>Reads the shim's socket address from path (Go: ReadAddress). Throws Go's errors.</summary>
    public static string ReadAddress(string path)
    {
        byte[] data = GoOs.ReadFile(Path.GetFullPath(path));
        if (data.Length == 0)
        {
            throw ErrNoAddress;
        }
        return Encoding.UTF8.GetString(data);
    }

    /// <summary>The shim binary name of a runtime name (Go: BinaryName); empty if the name is invalid.</summary>
    public static string BinaryName(string runtime)
    {
        string[] parts = runtime.Split('.');
        if (parts.Length < 2 || parts[0].Length == 0)
        {
            return "";
        }
        return $"containerd-shim-{parts[^2]}-{parts[^1]}";
    }

    /// <summary>Go: sys.OOMScoreAdjMin.</summary>
    public const int OOMScoreAdjMin = -1000;

    /// <summary>Go: sys.OOMScoreAdjMax.</summary>
    public const int OOMScoreAdjMax = 1000;

    /// <summary>
    /// Writes score to /proc/pid/oom_score_adj (Go: sys.SetOOMScore). A
    /// permission error is ignored when unprivileged or in a user namespace.
    /// </summary>
    public static void SetOOMScore(long pid, int score)
    {
        if (score is > OOMScoreAdjMax or < OOMScoreAdjMin)
        {
            throw new RunscException($"value out of range ({score}): OOM score must be between {OOMScoreAdjMin} and {OOMScoreAdjMax}");
        }
        string path = $"/proc/{pid}/oom_score_adj";
        using GoFile f = GoOs.OpenFile(path, 0x1 /* O_WRONLY */, 0);
        byte[] text = Encoding.ASCII.GetBytes(score.ToString(CultureInfo.InvariantCulture));
        int r = (int)Posix.Write(f.Fd, text);
        if (r < 0)
        {
            Errno err = HostErrno.FromResult(r);
            if (err is Errno.EACCES or Errno.EPERM && (Posix.Geteuid() != 0 || RunningInUserNS()))
            {
                return;
            }
            throw new GoPathError("write", path, err);
        }
    }

    // Go: userns.RunningInUserNS: the uid map is not the identity of the whole range.
    private static bool RunningInUserNS()
    {
        try
        {
            string[] f = File.ReadAllText("/proc/self/uid_map").Split((char[])[' ', '\t', '\n'], StringSplitOptions.RemoveEmptyEntries);
            return !(f.Length == 3 && f[0] == "0" && f[1] == "0" && f[2] == "4294967295");
        }
        catch (IOException)
        {
            return false;
        }
    }

    /// <summary>
    /// Removes the shim's sockets: the one in the address file, then the
    /// socket and debug socket for the flags (Go: cleanupSockets).
    /// </summary>
    public static void CleanupSockets(ShimContext ctx, string socketFlag, string debugSocketFlag, string addressFlag, string id)
    {
        try
        {
            TryRemoveSocket(ReadAddress("address"));
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
        }
        try
        {
            TryRemoveSocket(socketFlag.Length > 0 ? "unix://" + socketFlag : SocketAddress(ctx, addressFlag, id, false));
        }
        catch (RunscException)
        {
        }
        try
        {
            TryRemoveSocket(debugSocketFlag.Length > 0 ? "unix://" + debugSocketFlag : SocketAddress(ctx, addressFlag, id, true));
        }
        catch (RunscException)
        {
        }
    }
}
