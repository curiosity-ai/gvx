// Ports pkg/gvx/control/endpoint.go, endpoint_unix.go, and
// endpoint_windows.go: endpoint parsing, runtime socket and token paths,
// per-run tokens, secure socket directories, and listener binding.

using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Gvx.Interop;
using Gvx.Runsc;

namespace Gvx.GvxControl;

/// <summary>A bound control listener with its request token (Go: Endpoint).</summary>
public sealed class Endpoint
{
    private const int ControlTokenBytes = 32;
    private const int MaxControlTokenFileBytes = 256;

    // Leaves room under macOS's 104-byte sockaddr_un.sun_path.
    internal const int MaxUnixSunPath = 100;

    public string Network = "";
    public string Address = "";
    public NetListener Listener = null!;
    public string Token = "";
    public string TokenPath = "";

    /// <summary>Removes the socket file and token file. Call only before host lockdown.</summary>
    public Action Cleanup = static () => { };

    /// <summary>
    /// ParseEndpoint resolves a socket specification into a network and
    /// address. It accepts Unix paths and loopback TCP addresses.
    /// </summary>
    public static (string Network, string Address) ParseEndpoint(string raw)
    {
        string s = GoText.TrimSpace(raw);
        if (s.Length == 0)
        {
            throw new RunscException("control socket address is empty");
        }
        if (s.StartsWith("tcp://", StringComparison.Ordinal))
        {
            string addr = s["tcp://".Length..];
            ValidateLoopbackTCPAddr(addr);
            return ("tcp", addr);
        }
        if (s.StartsWith("unix://", StringComparison.Ordinal))
        {
            return ("unix", s["unix://".Length..]);
        }
        if (s.StartsWith("unix:", StringComparison.Ordinal))
        {
            return ("unix", s["unix:".Length..]);
        }
        if (s.IndexOfAny(['/', '\\']) < 0)
        {
            if (GoNet.SplitHostPort(s, out string host, out string port, out _) && port.Length != 0)
            {
                if (host == "localhost")
                {
                    return ("tcp", s);
                }
                if (ParseIP(host) is { } ip)
                {
                    if (!ip.IsLoopback)
                    {
                        throw new RunscException($"control TCP socket must bind a loopback address, got {GoText.Quote(s)}");
                    }
                    return ("tcp", s);
                }
            }
        }
        return ("unix", s);
    }

    // net.ParseIP: IPv4, IPv6, or IPv4-mapped IPv6, without a zone.
    internal static NetipAddr? ParseIP(string s) =>
        NetipAddr.TryParse(s, out NetipAddr a) && a.Zone is null or "" ? a : null;

    private static void ValidateLoopbackTCPAddr(string addr)
    {
        if (!GoNet.SplitHostPort(addr, out string host, out string port, out _) || port.Length == 0)
        {
            throw new RunscException($"invalid TCP control socket address {GoText.Quote(addr)}");
        }
        if (host == "localhost")
        {
            return;
        }
        if (ParseIP(host) is not { IsLoopback: true })
        {
            throw new RunscException($"control TCP socket must bind a loopback address, got {GoText.Quote(addr)}");
        }
    }

    private static bool ValidSandboxName(string name)
    {
        if (name.Length == 0 || !char.IsAsciiLetterOrDigit(name[0]))
        {
            return false;
        }
        foreach (char c in name)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('_' or '.' or '-'))
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>NamedSocketPath returns the owner-only runtime Unix socket path for a named sandbox.</summary>
    public static string NamedSocketPath(string name)
    {
        name = GoText.TrimSpace(name);
        if (!ValidSandboxName(name))
        {
            throw new RunscException($"invalid sandbox name {GoText.Quote(name)} (want [a-zA-Z0-9][a-zA-Z0-9_.-]*)");
        }
        string dir = RuntimeSocketDir();
        string sock = HostOs.Join(dir, name + ".sock");
        if (!OperatingSystem.IsWindows() && Encoding.UTF8.GetByteCount(sock) > MaxUnixSunPath)
        {
            throw new RunscException($"control socket path {GoText.Quote(sock)} exceeds {MaxUnixSunPath} bytes");
        }
        return sock;
    }

    internal static string RuntimeSocketDir() =>
        RuntimeSocketDirFor(Server.HostGoos, HostOs.Getenv, HostOs.UserCacheDir, HostOs.TempDir, HostOs.Geteuid);

    /// <summary>runtimeSocketDirFor: the runtime socket directory for goos, with injected host lookups.</summary>
    internal static string RuntimeSocketDirFor(string goos, Func<string, string> getenv, Func<string> userCacheDir, Func<string> tempDir, Func<int> geteuid)
    {
        if (goos == "windows")
        {
            string? b = TryCall(userCacheDir);
            if (string.IsNullOrEmpty(b))
            {
                return HostOs.Join(tempDir(), "gvx-run");
            }
            return HostOs.Join(b, "gvx", "run");
        }
        if (goos is "linux" or "android")
        {
            string xdg = GoText.TrimSpace(getenv("XDG_RUNTIME_DIR"));
            if (xdg.Length != 0)
            {
                string cand = HostOs.Join(xdg, "gvx");
                if (Encoding.UTF8.GetByteCount(cand) + 40 <= MaxUnixSunPath)
                {
                    return cand;
                }
            }
        }
        if (goos == "android")
        {
            // Android has no /tmp. Check TMPDIR before the cache directory,
            // since Go's os.TempDir falls back to an unwritable path there.
            string tmp = GoText.TrimSpace(getenv("TMPDIR"));
            if (GoPath.IsAbs(tmp))
            {
                string clean = GoPath.Clean(tmp);
                if (clean != "/tmp")
                {
                    string cand = HostOs.Join(clean, "gvx-run");
                    if (Encoding.UTF8.GetByteCount(cand) + 16 <= MaxUnixSunPath)
                    {
                        return cand;
                    }
                }
            }
            if (TryCall(userCacheDir) is { } b)
            {
                b = GoText.TrimSpace(b);
                if (GoPath.IsAbs(b))
                {
                    return HostOs.Join(GoPath.Clean(b), "gvx-run");
                }
            }
            string t = GoText.TrimSpace(tempDir());
            if (GoPath.IsAbs(t))
            {
                string clean = GoPath.Clean(t);
                if (clean != "/tmp")
                {
                    return HostOs.Join(clean, "gvx-run-" + geteuid().ToString(System.Globalization.CultureInfo.InvariantCulture));
                }
            }
        }
        // macOS limits sun_path to 104 bytes; use a short uid-scoped /tmp directory.
        return HostOs.Join("/tmp", "gvx-run-" + geteuid().ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    private static string? TryCall(Func<string> f)
    {
        try
        {
            return f();
        }
        catch (RunscException)
        {
            return null;
        }
    }

    /// <summary>TokenRequired: whether a listener on network needs a per-run token on this host.</summary>
    public static bool TokenRequired(string network) => network == "tcp" || OperatingSystem.IsWindows();

    internal static string ControlTokenDir()
    {
        if (TryCall(HostOs.UserCacheDir) is { Length: > 0 } b)
        {
            return HostOs.Join(b, "gvx", "control");
        }
        if (OperatingSystem.IsWindows())
        {
            return HostOs.Join(HostOs.TempDir(), "gvx-control");
        }
        return HostOs.Join(HostOs.TempDir(), "gvx-control-" + HostOs.Geteuid().ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    /// <summary>DefaultTokenPath returns the default token file path of an endpoint.</summary>
    public static string DefaultTokenPath(string network, string address)
    {
        if (network == "unix")
        {
            return address + ".token";
        }
        if (!GoNet.SplitHostPort(address, out string host, out string port, out _) || port.Length == 0)
        {
            throw new RunscException($"invalid TCP control address {GoText.Quote(address)}");
        }
        string dir = ControlTokenDir();
        string prefix = "tcp-";
        if (ParseIP(host) is { } ip && !ip.Is4 && !ip.Is4In6)
        {
            prefix = "tcp6-";
        }
        return HostOs.Join(dir, prefix + port + ".token");
    }

    /// <summary>NewToken generates a random 256-bit hexadecimal token.</summary>
    public static string NewToken() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(ControlTokenBytes));

    internal static bool IsManagedControlDir(string clean)
    {
        try
        {
            if (HostOs.Clean(RuntimeSocketDir()) == clean)
            {
                return true;
            }
        }
        catch (RunscException)
        {
        }
        return HostOs.Clean(ControlTokenDir()) == clean;
    }

    private static void WriteTokenFile(string path, string token)
    {
        string dir = HostOs.Dir(path);
        try
        {
            EnsureSecureSocketDir(dir);
        }
        catch (RunscException e)
        {
            throw new RunscException($"create control token directory {GoText.Quote(dir)}: {e.Message}", e);
        }
        WriteTokenFilePlatform(path, token);
    }

    /// <summary>
    /// ReadToken reads a control token from overridePath, or from the
    /// endpoint's default path. A missing default file gives an empty token,
    /// since POSIX Unix sockets need none.
    /// </summary>
    public static string ReadToken(string network, string address, string overridePath)
    {
        string path = GoText.TrimSpace(overridePath);
        bool isExplicit = path.Length != 0;
        if (!isExplicit)
        {
            path = DefaultTokenPath(network, address);
        }
        byte[]? data = TryReadToken(path, out Exception? err);
        if (data is null && HostOs.IsNotExist(err) && !isExplicit && network == "tcp")
        {
            if (GoNet.SplitHostPort(address, out string host, out string port, out _) && host == "localhost")
            {
                string alt = HostOs.Join(HostOs.Dir(path), "tcp6-" + port + ".token");
                if (TryReadToken(alt, out _) is { } altData)
                {
                    data = altData;
                    err = null;
                }
            }
        }
        if (data is null && HostOs.IsNotExist(err) && !isExplicit)
        {
            return "";
        }
        if (data is null)
        {
            throw new RunscException($"read control token {GoText.Quote(path)}: {err!.Message}", err);
        }
        int n = data.Length;
        while (n > 0 && data[n - 1] is (byte)'\n' or (byte)'\r')
        {
            n--;
        }
        return Encoding.UTF8.GetString(data, 0, n);
    }

    private static byte[]? TryReadToken(string path, out Exception? err)
    {
        err = null;
        if (Directory.Exists(path))
        {
            // Go opens a directory, then its read fails.
            err = OperatingSystem.IsWindows()
                ? new RunscException($"read {path}: Incorrect function.")
                : HostOs.PathError("read", path, 21 /* EISDIR on Linux and macOS */);
            return null;
        }
        try
        {
            using var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            byte[] buf = new byte[MaxControlTokenFileBytes];
            int got = 0;
            while (got < buf.Length)
            {
                int n = f.Read(buf, got, buf.Length - got);
                if (n <= 0)
                {
                    break;
                }
                got += n;
            }
            return buf[..got];
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            err = OperatingSystem.IsWindows() ? new RunscException($"open {path}: {WinError(e)}", e) : HostOs.PathError("open", path, UnixErrno(e));
            return null;
        }
    }

    // The host errno behind a .NET I/O exception on Unix.
    private static int UnixErrno(Exception e) => e switch
    {
        FileNotFoundException or DirectoryNotFoundException => 2,
        UnauthorizedAccessException => 13,
        _ when e.HResult is > 0 and < 4096 => e.HResult,
        _ => 5,
    };

    private static string WinError(Exception e) => e switch
    {
        FileNotFoundException => "The system cannot find the file specified.",
        DirectoryNotFoundException => "The system cannot find the path specified.",
        UnauthorizedAccessException => "Access is denied.",
        _ => e.Message,
    };

    /// <summary>TokenMatches compares tokens in constant time. An empty expected token accepts every request.</summary>
    public static bool TokenMatches(string expected, string presented)
    {
        if (expected.Length == 0)
        {
            return true;
        }
        return CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(expected), Encoding.UTF8.GetBytes(presented));
    }

    /// <summary>Configures Listen.</summary>
    public sealed class ListenOptions
    {
        /// <summary>Overrides the default token file path and forces token auth even on POSIX Unix sockets.</summary>
        public string TokenFile = "";
    }

    /// <summary>
    /// Listen binds a control endpoint. Token files are written only after
    /// the bind succeeds, so a failed bind never overwrites a live token.
    /// </summary>
    public static Endpoint Listen(string raw, ListenOptions opts)
    {
        (string network, string address) = ParseEndpoint(raw);
        string token = "", tokenPath = "";
        string tokenFile = GoText.TrimSpace(opts.TokenFile);
        bool needToken = TokenRequired(network) || tokenFile.Length != 0;
        if (needToken)
        {
            token = NewToken();
            tokenPath = tokenFile.Length != 0 ? tokenFile : DefaultTokenPath(network, address);
        }
        void RemoveToken()
        {
            if (tokenPath.Length != 0)
            {
                RemoveFile(tokenPath);
            }
        }

        if (network == "tcp")
        {
            Socket ln = ListenTcp(address);
            var nl = new NetListener(ln);
            var ep = (IPEndPoint)ln.LocalEndPoint!;
            if (!IPAddress.IsLoopback(ep.Address))
            {
                nl.Close();
                throw new RunscException($"control TCP socket bound non-loopback address {GoText.Quote(nl.Addr)}");
            }
            string actualAddr = nl.Addr;
            if (tokenPath.Length != 0 && tokenFile.Length == 0)
            {
                try
                {
                    tokenPath = DefaultTokenPath("tcp", actualAddr);
                }
                catch
                {
                    nl.Close();
                    throw;
                }
            }
            if (tokenPath.Length != 0)
            {
                try
                {
                    WriteTokenFile(tokenPath, token);
                }
                catch
                {
                    nl.Close();
                    throw;
                }
            }
            return new Endpoint
            {
                Network = "tcp",
                Address = actualAddr,
                Listener = nl,
                Token = token,
                TokenPath = tokenPath,
                Cleanup = () =>
                {
                    RemoveToken();
                },
            };
        }

        string parent = HostOs.Dir(address);
        if (parent.Length != 0 && parent != ".")
        {
            EnsureSecureSocketDir(parent);
        }
        if (LstatSocket(address, out bool exists, out bool isSocket) && exists)
        {
            if (!isSocket)
            {
                throw new RunscException($"control socket path {GoText.Quote(address)} already exists and is not a socket");
            }
            // Probe whether a live listener serves this socket before replacing it.
            if (ProbeUnix(address))
            {
                throw new RunscException($"control socket {GoText.Quote(address)} is already in use by a live sandbox");
            }
            if (RemoveFileErr(address) is { } rerr)
            {
                throw new RunscException($"remove stale control socket {GoText.Quote(address)}: {rerr.Message}", rerr);
            }
        }
        Socket us = ListenUnix(address);
        var unl = new NetListener(us);
        if (!OperatingSystem.IsWindows() && HostOs.Chmod(address, 0x180 /* 0600 */) is { } cerr)
        {
            unl.Close();
            RemoveFile(address);
            throw new RunscException($"chmod control socket {GoText.Quote(address)}: {cerr.Message}", cerr);
        }
        if (tokenPath.Length != 0)
        {
            try
            {
                WriteTokenFile(tokenPath, token);
            }
            catch
            {
                unl.Close();
                RemoveFile(address);
                throw;
            }
        }
        return new Endpoint
        {
            Network = "unix",
            Address = address,
            Listener = unl,
            Token = token,
            TokenPath = tokenPath,
            Cleanup = () =>
            {
                RemoveFile(address);
                RemoveToken();
            },
        };
    }

    private static Socket ListenTcp(string address)
    {
        GoNet.SplitHostPort(address, out string host, out string port, out _);
        IPAddress ip;
        if (host == "localhost")
        {
            ip = IPAddress.Loopback;
        }
        else if (host.Length == 0)
        {
            ip = IPAddress.IPv6Any;
        }
        else if (!IPAddress.TryParse(host, out ip!))
        {
            throw new RunscException($"listen tcp {address}: lookup {host}: no such host");
        }
        if (!int.TryParse(port, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int p) || p > 65535)
        {
            throw new RunscException($"listen tcp: address {address}: invalid port");
        }
        var s = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            if (ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.Equals(IPAddress.IPv6Any))
            {
                s.DualMode = true;
            }
            if (!OperatingSystem.IsWindows())
            {
                s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            }
            s.Bind(new IPEndPoint(ip, p));
            s.Listen(4096);
            return s;
        }
        catch (SocketException e)
        {
            s.Dispose();
            throw new RunscException($"listen tcp {address}: bind: {e.Message}", e);
        }
    }

    // The socket is created outside System.Net.Sockets, which would delete
    // the socket file when the listener closes; Go keeps it.
    private static Socket ListenUnix(string address)
    {
        if (OperatingSystem.IsWindows())
        {
            int we = Win32UnixSocket.Listen(address, 4096, out nint h);
            if (we != 0)
            {
                throw new RunscException($"listen unix {address}: bind: {Win32.ErrorText((uint)we)}");
            }
            return new Socket(new SafeSocketHandle(h, true));
        }
        int e = UnixSocket.Socket(false, out int fd);
        if (e != 0)
        {
            throw new RunscException($"listen unix {address}: socket: {HostOs.ErrText(e)}");
        }
        e = UnixSocket.Bind(fd, address);
        if (e == 0)
        {
            e = UnixSocket.Listen(fd, 4096);
            if (e != 0)
            {
                UnixSocket.Close(fd);
                throw new RunscException($"listen unix {address}: listen: {HostOs.ErrText(e)}");
            }
        }
        else
        {
            UnixSocket.Close(fd);
            throw new RunscException($"listen unix {address}: bind: {HostOs.ErrText(e)}");
        }
        return new Socket(new SafeSocketHandle(fd, true));
    }

    /// <summary>net.Dial (DialContext) for "unix" or "tcp".</summary>
    internal static NetConn DialSocket(string network, string address, CancellationToken ctx)
    {
        Socket s;
        EndPoint ep;
        if (network == "unix")
        {
            s = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            ep = new UnixDomainSocketEndPoint(address);
        }
        else
        {
            if (!GoNet.SplitHostPort(address, out string host, out string port, out string? err))
            {
                throw new RunscException($"dial tcp {address}: {err}");
            }
            IPAddress ip = host == "localhost" ? IPAddress.Loopback : IPAddress.Parse(host);
            s = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            ep = new IPEndPoint(ip, int.Parse(port, System.Globalization.CultureInfo.InvariantCulture));
        }
        try
        {
            s.ConnectAsync(ep, ctx).AsTask().GetAwaiter().GetResult();
            return NetConn.FromSocket(s);
        }
        catch (OperationCanceledException)
        {
            s.Dispose();
            throw ControlErrors.Wrap(ControlErrors.Canceled);
        }
        catch (SocketException e)
        {
            s.Dispose();
            throw new RunscException($"dial {network} {address}: connect: {e.Message}", e);
        }
    }

    private static bool ProbeUnix(string address)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
        try
        {
            NetConn c = DialSocket("unix", address, cts.Token);
            c.Close();
            return true;
        }
        catch (RunscException)
        {
            return false;
        }
    }

    private static bool LstatSocket(string path, out bool exists, out bool isSocket)
    {
        if (OperatingSystem.IsWindows())
        {
            var fi = new FileInfo(path);
            exists = fi.Exists || Directory.Exists(path);
            // Go's Windows Lstat reports AF_UNIX socket files (reparse tag
            // IO_REPARSE_TAG_AF_UNIX) as ModeSocket.
            isSocket = exists && (fi.Attributes & FileAttributes.ReparsePoint) != 0 && fi.LinkTarget is null;
            return true;
        }
        int e = HostOs.Stat(path, false, out HostOs.UnixInfo info);
        exists = e == 0;
        isSocket = exists && info.IsSocket;
        return true;
    }

    private static void RemoveFile(string path) => RemoveFileErr(path);

    private static RunscException? RemoveFileErr(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return HostOs.Remove(path);
        }
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path);
            }
            else
            {
                if (!File.Exists(path))
                {
                    return new RunscException($"remove {path}: The system cannot find the file specified.", new FileNotFoundException());
                }
                File.Delete(path);
            }
            return null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return new RunscException($"remove {path}: {WinError(e)}", e);
        }
    }

    // --------------------------------------------------- endpoint_unix.go

    internal static void EnsureSecureSocketDir(string dir)
    {
        if (OperatingSystem.IsWindows())
        {
            EnsureSecureSocketDirWindows(dir);
            return;
        }
        string clean = HostOs.Clean(dir);
        bool requirePrivate = IsManagedControlDir(clean);
        if (HostOs.Stat(clean, false, out HostOs.UnixInfo info) == 0)
        {
            VerifyUnixSocketDir(dir, clean, info, requirePrivate);
            return;
        }
        try
        {
            HostOs.MkdirAll(clean, 0x1C0 /* 0700 */);
        }
        catch (RunscException e)
        {
            throw new RunscException($"create control socket directory {GoText.Quote(dir)}: {e.Message}", e);
        }
        int se = HostOs.Stat(clean, false, out info);
        if (se != 0)
        {
            RunscException pe = HostOs.PathError("lstat", clean, se);
            throw new RunscException($"stat control socket directory {GoText.Quote(dir)}: {pe.Message}", pe);
        }
        VerifyUnixSocketDir(dir, clean, info, requirePrivate);
    }

    private static void VerifyUnixSocketDir(string rawDir, string clean, HostOs.UnixInfo info, bool requirePrivate)
    {
        if (info.IsSymlink)
        {
            // On macOS, /tmp is a system symlink to private/tmp.
            if (clean != "/tmp" || requirePrivate)
            {
                throw new RunscException($"control socket directory {GoText.Quote(rawDir)} must not be a symlink");
            }
            if (HostOs.Stat(clean, true, out HostOs.UnixInfo resolved) != 0 || !resolved.IsDir)
            {
                throw new RunscException($"control socket directory {GoText.Quote(rawDir)} is not a directory");
            }
            info = resolved;
        }
        if (!info.IsDir)
        {
            throw new RunscException($"control socket directory {GoText.Quote(rawDir)} is not a directory");
        }
        // Shared system temp roots with the sticky bit prevent cross-user unlinking.
        if (!requirePrivate && info.Sticky && (clean == "/tmp" || clean == "/private/tmp" || clean == HostOs.Clean(HostOs.TempDir())))
        {
            return;
        }
        uint wantUID = (uint)HostOs.Geteuid();
        if (info.Uid != wantUID)
        {
            throw new RunscException($"control socket directory {GoText.Quote(rawDir)} is owned by uid {info.Uid} (want {wantUID})");
        }
        uint perm = info.Perm;
        if (requirePrivate)
        {
            if ((perm & 0x3F) != 0)
            {
                throw new RunscException($"control socket directory {GoText.Quote(rawDir)} has unsafe permissions {Octal4(perm)} (want 0700)");
            }
        }
        else if ((perm & 0x12) != 0)
        {
            throw new RunscException($"control socket directory {GoText.Quote(rawDir)} is group- or world-writable ({Octal4(perm)})");
        }
    }

    // %04o of an os.FileMode permission value.
    private static string Octal4(uint v) => Convert.ToString(v, 8).PadLeft(4, '0');

    private static void WriteTokenFilePlatform(string path, string token)
    {
        if (OperatingSystem.IsWindows())
        {
            WriteTokenFileWindows(path, token);
            return;
        }
        if (HostOs.Remove(path) is { } rerr && !HostOs.IsNotExist(rerr))
        {
            throw new RunscException($"remove stale control token {GoText.Quote(path)}: {rerr.Message}", rerr);
        }
        int fd;
        try
        {
            fd = HostOs.CreateExclusive(path, 0x180 /* 0600 */);
        }
        catch (RunscException e)
        {
            throw new RunscException($"create control token {GoText.Quote(path)}: {e.Message}", e);
        }
        try
        {
            HostOs.WriteAll(fd, path, Encoding.UTF8.GetBytes(token + "\n"));
        }
        catch (RunscException e)
        {
            Posix.Close(fd);
            HostOs.Remove(path);
            throw new RunscException($"write control token {GoText.Quote(path)}: {e.Message}", e);
        }
        if (Posix.Close(fd) is var ce and < 0)
        {
            HostOs.Remove(path);
            RunscException pe = HostOs.PathError("close", path, -ce);
            throw new RunscException($"close control token {GoText.Quote(path)}: {pe.Message}", pe);
        }
    }

    // ------------------------------------------------ endpoint_windows.go

    private static void EnsureSecureSocketDirWindows(string dir)
    {
        string clean = HostOs.Clean(dir);
        var di = new DirectoryInfo(clean);
        var fi = new FileInfo(clean);
        if (di.Exists || fi.Exists)
        {
            FileSystemInfo info = di.Exists ? di : fi;
            if (info.LinkTarget is not null)
            {
                throw new RunscException($"control socket directory {GoText.Quote(dir)} must not be a symlink");
            }
            if (!di.Exists)
            {
                throw new RunscException($"control socket directory {GoText.Quote(dir)} is not a directory");
            }
            return;
        }
        try
        {
            MkdirAllWindows(clean);
        }
        catch (RunscException e)
        {
            throw new RunscException($"create control socket directory {GoText.Quote(dir)}: {e.Message}", e);
        }
    }

    // os.MkdirAll on Windows: a file in the way is syscall.ENOTDIR, which
    // Windows spells ERROR_PATH_NOT_FOUND.
    private static void MkdirAllWindows(string path)
    {
        if (Directory.Exists(path))
        {
            return;
        }
        if (File.Exists(path))
        {
            throw new RunscException($"mkdir {path}: The system cannot find the path specified.");
        }
        int i = path.Length;
        while (i > 0 && GoPathWindows.IsPathSeparator(path[i - 1]))
        {
            i--;
        }
        int j = i;
        while (j > 0 && !GoPathWindows.IsPathSeparator(path[j - 1]))
        {
            j--;
        }
        if (j > 1)
        {
            string parent = path[..(j - 1)];
            if (parent.Length == 2 && parent[1] == ':')
            {
                parent += "\\";
            }
            MkdirAllWindows(parent);
        }
        try
        {
            Directory.CreateDirectory(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            if (Directory.Exists(path))
            {
                return;
            }
            throw new RunscException($"mkdir {path}: {WinError(e)}", e);
        }
    }

    /// <summary>The owner-only SDDL for token files (Go: ownerOnlySecurityAttributes).</summary>
    internal static string OwnerOnlySddl(string ownerSid)
    {
        string sddl = "D:P(A;;GA;;;" + ownerSid + ")";
        if (ownerSid != "S-1-5-18")
        {
            sddl += "(A;;GA;;;SY)";
        }
        return sddl;
    }

    [SupportedOSPlatform("windows")]
    private static void WriteTokenFileWindowsCore(string path, string token)
    {
        if (RemoveFileErr(path) is { } rerr && rerr.InnerException is not FileNotFoundException and not DirectoryNotFoundException)
        {
            throw new RunscException($"remove stale control token {GoText.Quote(path)}: {rerr.Message}", rerr);
        }
        string owner = System.Security.Principal.WindowsIdentity.GetCurrent().User!.Value;
        int err = Nt.SecurityDescriptorFromString(OwnerOnlySddl(owner), out nint sd);
        if (err != 0)
        {
            throw new RunscException("build token file security descriptor: " + Win32.ErrorText((uint)err));
        }
        nint h;
        try
        {
            const uint genericWrite = 0x40000000, createNew = 1, attrNormal = 0x80;
            err = Nt.CreateFile(path, genericWrite, 0, sd, createNew, attrNormal, out h);
        }
        finally
        {
            Nt.Free(sd);
        }
        if (err != 0)
        {
            throw new RunscException($"create control token {GoText.Quote(path)}: {Win32.ErrorText((uint)err)}");
        }
        byte[] data = Encoding.UTF8.GetBytes(token + "\n");
        int werr = Win32.Write(h, data, out int done);
        if (werr != 0 || done != data.Length)
        {
            Win32.Close(h);
            RemoveFile(path);
            throw new RunscException($"write control token {GoText.Quote(path)}: write {path}: {Win32.ErrorText((uint)werr)}");
        }
        if (Win32.Close(h) is var cerr and not 0)
        {
            RemoveFile(path);
            throw new RunscException($"close control token {GoText.Quote(path)}: close {path}: {Win32.ErrorText((uint)cerr)}");
        }
    }

    private static void WriteTokenFileWindows(string path, string token)
    {
        if (OperatingSystem.IsWindows())
        {
            WriteTokenFileWindowsCore(path, token);
        }
    }
}
