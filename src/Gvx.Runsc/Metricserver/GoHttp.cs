// The subset of Go's net/http server that runsc/metricserver uses: an
// HTTP/1.x server over a Unix or TCP listener, a ServeMux with exact and "/"
// patterns, and Go's response framing (sorted handler headers, then Date,
// Content-Length, the sniffed Content-Type, Connection, and
// Transfer-Encoding; chunked once a body passes 2048 bytes). Ports the parts
// of net/http/server.go, request.go, and url.go that these paths reach.
// Sockets are driven with poll(2) and raw reads and writes, so closing the
// listener or an idle connection wakes its thread.

using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using LinuxAbi = Gvx.Abi.Linux;

namespace Gvx.Runsc.Metricserver;

/// <summary>An HTTP request (Go: *http.Request), as the handlers read it.</summary>
internal sealed class GoHttpRequest
{
    public string Method = "";

    /// <summary>The decoded path (Go: URL.Path).</summary>
    public string Path = "";

    /// <summary>The path as sent (Go: URL.EscapedPath()).</summary>
    public string EscapedPath = "";

    /// <summary>The query without '?' (Go: URL.RawQuery).</summary>
    public string RawQuery = "";

    public int ProtoMajor = 1;
    public int ProtoMinor = 1;

    /// <summary>Request headers by canonical key.</summary>
    public Dictionary<string, List<string>> Header = new(StringComparer.Ordinal);

    /// <summary>Whether the connection closes after this request (Go: Close).</summary>
    public bool Close;

    /// <summary>Canceled when the server shuts down the connection (Go: Context().Done()).</summary>
    public CancellationToken Aborted;

    /// <summary>The first value of key in the query, ignoring malformed pairs (Go: URL.Query().Get).</summary>
    public string QueryGet(string key) => GoHttp.ParseQuery(RawQuery, out _).TryGetValue(key, out List<string>? v) ? v[0] : "";

    /// <summary>Parses the form of a request without a body (Go: ParseForm then Form.Get).</summary>
    public GoError? ParseForm(out Dictionary<string, List<string>> form)
    {
        form = GoHttp.ParseQuery(RawQuery, out GoError? err);
        return err;
    }
}

/// <summary>An http.ResponseWriter with Go's buffering and header rules.</summary>
internal sealed class GoHttpResponseWriter
{
    // Go: bufferBeforeChunkingSize.
    private const int BufferBeforeChunking = 2048;

    private readonly GoHttpConn _conn;
    private readonly GoHttpRequest _req;
    private readonly MemoryStream _buf = new();
    private bool _wroteHeader;
    private bool _committed;
    private bool _chunked;
    private int _status = 200;
    private GoError? _err;

    internal GoHttpResponseWriter(GoHttpConn conn, GoHttpRequest req)
    {
        _conn = conn;
        _req = req;
    }

    /// <summary>The handler's header map, by canonical key, in insertion order.</summary>
    public Dictionary<string, List<string>> Header { get; } = new(StringComparer.Ordinal);

    /// <summary>Whether the connection must close after the response.</summary>
    internal bool CloseAfterReply;

    public void SetHeader(string key, string value) => Header[GoHttp.CanonicalKey(key)] = [value];

    public void DelHeader(string key) => Header.Remove(GoHttp.CanonicalKey(key));

    public void WriteHeader(int code)
    {
        if (_wroteHeader)
        {
            Log.Infof($"http: superfluous response.WriteHeader call");
            return;
        }
        _wroteHeader = true;
        _status = code;
    }

    /// <summary>Writes body bytes; returns the error of a failed connection.</summary>
    public GoError? Write(ReadOnlySpan<byte> b)
    {
        if (!_wroteHeader)
        {
            WriteHeader(200);
        }
        if (_err is not null)
        {
            return _err;
        }
        if (b.Length == 0)
        {
            return null;
        }
        if (!_committed)
        {
            if (_buf.Length + b.Length <= BufferBeforeChunking)
            {
                _buf.Write(b);
                return null;
            }
            // The buffer overflows before the handler finishes: the length is
            // unknown, so the body goes out chunked.
            _buf.Write(b);
            byte[] p = _buf.ToArray();
            _buf.SetLength(0);
            Commit(p, handlerDone: false);
            return WriteChunk(p);
        }
        return WriteChunk(b);
    }

    public GoError? WriteString(string s) => Write(Encoding.UTF8.GetBytes(s));

    private GoError? WriteChunk(ReadOnlySpan<byte> b)
    {
        if (!_chunked)
        {
            _err ??= _conn.WriteAll(b);
            return _err;
        }
        if (b.Length == 0)
        {
            return null;
        }
        _err ??= _conn.WriteAll(Encoding.ASCII.GetBytes(b.Length.ToString("x", CultureInfo.InvariantCulture) + "\r\n"));
        _err ??= _conn.WriteAll(b);
        _err ??= _conn.WriteAll("\r\n"u8);
        return _err;
    }

    // Go: chunkWriter.writeHeader.
    private void Commit(ReadOnlySpan<byte> p, bool handlerDone)
    {
        _committed = true;
        bool bodyAllowed = GoHttp.BodyAllowedForStatus(_status);
        string contentLength = "";
        string contentType = "";
        string connection = "";
        string transferEncoding = "";
        if (handlerDone && bodyAllowed && !Header.ContainsKey("Content-Length") && (_req.Method != "HEAD" || p.Length > 0))
        {
            contentLength = p.Length.ToString(CultureInfo.InvariantCulture);
        }
        bool hasCL = contentLength.Length != 0 || Header.ContainsKey("Content-Length");
        if (_req.Close || _conn.Server.ShuttingDown)
        {
            CloseAfterReply = true;
        }
        if (!hasCL && bodyAllowed)
        {
            if (_req.ProtoMajor > 1 || (_req.ProtoMajor == 1 && _req.ProtoMinor >= 1))
            {
                transferEncoding = "chunked";
                _chunked = true;
            }
            else
            {
                CloseAfterReply = true;
            }
        }
        if (CloseAfterReply && (_req.ProtoMajor > 1 || (_req.ProtoMajor == 1 && _req.ProtoMinor >= 1)))
        {
            Header.Remove("Connection");
            connection = "close";
        }
        if (!Header.ContainsKey("Content-Type") && bodyAllowed && p.Length > 0)
        {
            contentType = GoHttp.DetectContentType(p);
        }
        var sb = new StringBuilder();
        bool is11 = _req.ProtoMajor == 1 && _req.ProtoMinor >= 1;
        sb.Append(is11 ? "HTTP/1.1 " : "HTTP/1.0 ").Append(_status.ToString(CultureInfo.InvariantCulture)).Append(' ').Append(GoHttp.StatusText(_status)).Append("\r\n");
        foreach (string key in Header.Keys.Order(StringComparer.Ordinal))
        {
            foreach (string v in Header[key])
            {
                sb.Append(key).Append(": ").Append(v.Replace('\n', ' ').Replace('\r', ' ').Trim(' ', '\t')).Append("\r\n");
            }
        }
        sb.Append("Date: ").Append(DateTime.UtcNow.ToString("ddd, dd MMM yyyy HH:mm:ss", CultureInfo.InvariantCulture)).Append(" GMT\r\n");
        if (contentLength.Length != 0)
        {
            sb.Append("Content-Length: ").Append(contentLength).Append("\r\n");
        }
        if (contentType.Length != 0)
        {
            sb.Append("Content-Type: ").Append(contentType).Append("\r\n");
        }
        if (connection.Length != 0)
        {
            sb.Append("Connection: ").Append(connection).Append("\r\n");
        }
        if (transferEncoding.Length != 0)
        {
            sb.Append("Transfer-Encoding: ").Append(transferEncoding).Append("\r\n");
        }
        sb.Append("\r\n");
        _err ??= _conn.WriteAll(Encoding.UTF8.GetBytes(sb.ToString()));
    }

    // Go: response.finishRequest.
    internal GoError? Finish()
    {
        if (!_wroteHeader)
        {
            WriteHeader(200);
        }
        if (!_committed)
        {
            byte[] p = _buf.ToArray();
            Commit(p, handlerDone: true);
            if (_req.Method != "HEAD")
            {
                WriteChunk(p);
            }
        }
        if (_chunked)
        {
            _err ??= _conn.WriteAll("0\r\n\r\n"u8);
        }
        return _err;
    }
}

/// <summary>A connection's socket with poll-based reads and writes and deadlines.</summary>
internal sealed class GoHttpConn
{
    private readonly int _fd;
    private readonly byte[] _rbuf = new byte[4096];
    private int _rpos;
    private int _rlen;
    private int _closed;

    internal GoHttpConn(GoHttpServer server, int fd)
    {
        Server = server;
        _fd = fd;
    }

    internal GoHttpServer Server { get; }

    /// <summary>The read deadline in UTC ticks, or 0.</summary>
    internal long ReadDeadline;

    /// <summary>The write deadline in UTC ticks, or 0.</summary>
    internal long WriteDeadline;

    /// <summary>Whether the connection is idle between requests.</summary>
    internal volatile bool Idle = true;

    private int PollTimeout(long deadline)
    {
        if (deadline == 0)
        {
            return 200;
        }
        long left = (deadline - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond;
        return left <= 0 ? 0 : (int)Math.Min(left, 200);
    }

    // Waits for events; false on timeout, close, or a poll error.
    private bool Wait(short events, long deadline)
    {
        while (Volatile.Read(ref _closed) == 0)
        {
            if (deadline != 0 && DateTime.UtcNow.Ticks >= deadline)
            {
                return false;
            }
            Span<PollEvent> pe = [new PollEvent { FD = _fd, Events = events }];
            int r = Posix.Poll(pe, PollTimeout(deadline));
            if (r > 0)
            {
                return true;
            }
            if (r < 0 && r != -(int)Errno.EINTR)
            {
                return false;
            }
        }
        return false;
    }

    /// <summary>Reads one byte; -1 at EOF, on a timeout, or on an error.</summary>
    internal int ReadByte()
    {
        if (_rpos == _rlen && !Fill())
        {
            return -1;
        }
        return _rbuf[_rpos++];
    }

    /// <summary>Whether buffered or new bytes are available; false at EOF.</summary>
    internal bool Fill()
    {
        if (_rpos < _rlen)
        {
            return true;
        }
        while (true)
        {
            if (!Wait(1 /* POLLIN */, Volatile.Read(ref ReadDeadline)))
            {
                return false;
            }
            long n = Posix.Read(_fd, _rbuf);
            if (n > 0)
            {
                _rpos = 0;
                _rlen = (int)n;
                return true;
            }
            if (n == 0 || (n != -(long)Errno.EAGAIN && n != -(long)Errno.EINTR))
            {
                return false;
            }
        }
    }

    internal GoError? WriteAll(ReadOnlySpan<byte> b)
    {
        while (b.Length > 0)
        {
            long n = Posix.Write(_fd, b);
            if (n > 0)
            {
                b = b[(int)n..];
                continue;
            }
            if (n != -(long)Errno.EAGAIN && n != -(long)Errno.EINTR)
            {
                return new GoError($"write: {Gvx.Host.HostErrno.FromResult(n).HostMessage()}");
            }
            if (!Wait(4 /* POLLOUT */, Volatile.Read(ref WriteDeadline)))
            {
                return new GoError("write: i/o timeout");
            }
        }
        return null;
    }

    /// <summary>Shuts the socket down, which wakes a reader.</summary>
    internal void Shutdown() => Posix.Shutdown(_fd, 2 /* SHUT_RDWR */);

    internal void Close()
    {
        if (Interlocked.Exchange(ref _closed, 1) == 0)
        {
            Posix.Close(_fd);
        }
    }
}

/// <summary>An http.Server with a ServeMux (Go: http.Server and http.ServeMux).</summary>
internal sealed class GoHttpServer
{
    private readonly Dictionary<string, Action<GoHttpResponseWriter, GoHttpRequest>> _exact = new(StringComparer.Ordinal);
    private Action<GoHttpResponseWriter, GoHttpRequest>? _root;
    private readonly System.Threading.Lock _mu = new();
    private readonly HashSet<GoHttpConn> _conns = [];
    private readonly CancellationTokenSource _closing = new();
    private int _listenFD = -1;
    private string? _unlinkOnClose;
    private volatile bool _shuttingDown;

    /// <summary>Go: ReadTimeout.</summary>
    public long ReadTimeoutNs;

    /// <summary>Go: WriteTimeout.</summary>
    public long WriteTimeoutNs;

    internal bool ShuttingDown => _shuttingDown;

    /// <summary>Registers handler for pattern, an exact path or "/" (Go: ServeMux.HandleFunc).</summary>
    public void HandleFunc(string pattern, Action<GoHttpResponseWriter, GoHttpRequest> handler)
    {
        if (pattern == "/")
        {
            _root = handler;
        }
        else
        {
            _exact[pattern] = handler;
        }
    }

    /// <summary>
    /// Listens on a Unix socket path (network "unix") or a TCP address. The
    /// error text follows Go's *net.OpError.
    /// </summary>
    public GoError? Listen(string network, string address)
    {
        if (network == "unix")
        {
            byte[] sa = new byte[110];
            BinaryPrimitives.WriteUInt16LittleEndian(sa, 1 /* AF_UNIX */);
            byte[] path = Encoding.UTF8.GetBytes(address);
            if (path.Length >= 108)
            {
                return new GoError($"listen unix {address}: bind: invalid argument");
            }
            path.CopyTo(sa, 2);
            int fd = Posix.Socket(1, 1 /* SOCK_STREAM */ | LinuxAbi.SOCK_CLOEXEC, 0);
            if (fd < 0)
            {
                return OpErr("unix", address, "socket", fd);
            }
            int r = Posix.BindRaw(fd, sa.AsSpan(0, 2 + path.Length + 1));
            if (r < 0)
            {
                Posix.Close(fd);
                return OpErr("unix", address, "bind", r);
            }
            r = Posix.ListenRaw(fd, 4096);
            if (r < 0)
            {
                Posix.Close(fd);
                return OpErr("unix", address, "listen", r);
            }
            _listenFD = fd;
            _unlinkOnClose = address;
            return null;
        }
        return ListenTCP(address);
    }

    private GoError? ListenTCP(string address)
    {
        int colon = address.LastIndexOf(':');
        if (colon < 0)
        {
            return new GoError($"listen tcp {address}: address {address}: missing port in address");
        }
        string host = address[..colon].Trim('[', ']');
        if (!ushort.TryParse(address[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out ushort port))
        {
            return new GoError($"listen tcp: lookup port {address[(colon + 1)..]}: unknown port");
        }
        IPAddress ip;
        if (host.Length == 0)
        {
            ip = IPAddress.IPv6Any;
        }
        else if (host == "localhost")
        {
            ip = IPAddress.Loopback;
        }
        else if (!IPAddress.TryParse(host, out ip!))
        {
            return new GoError($"listen tcp: lookup {host}: no such host");
        }
        bool v6 = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
        int fd = Posix.Socket(v6 ? 10 : 2, 1 /* SOCK_STREAM */ | LinuxAbi.SOCK_CLOEXEC, 0);
        if (fd < 0)
        {
            return OpErr("tcp", address, "socket", fd);
        }
        Span<byte> one = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(one, 1);
        Posix.Setsockopt(fd, 1 /* SOL_SOCKET */, 2 /* SO_REUSEADDR */, one);
        if (v6 && host.Length == 0)
        {
            Span<byte> zero = stackalloc byte[4];
            Posix.Setsockopt(fd, 41 /* IPPROTO_IPV6 */, 26 /* IPV6_V6ONLY */, zero);
        }
        byte[] sa = new byte[v6 ? 28 : 16];
        BinaryPrimitives.WriteUInt16LittleEndian(sa, (ushort)(v6 ? 10 : 2));
        BinaryPrimitives.WriteUInt16BigEndian(sa.AsSpan(2), port);
        ip.GetAddressBytes().CopyTo(sa, v6 ? 8 : 4);
        string step = "bind";
        int r = Posix.BindRaw(fd, sa);
        if (r >= 0)
        {
            step = "listen";
            r = Posix.ListenRaw(fd, 4096);
        }
        if (r < 0)
        {
            Posix.Close(fd);
            return OpErr("tcp", address, step, r);
        }
        _listenFD = fd;
        return null;
    }

    private static GoError OpErr(string net, string addr, string syscall, long r) =>
        new($"listen {net} {addr}: {syscall}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");

    /// <summary>
    /// Accepts connections until Shutdown and serves each on its own
    /// thread. Returns ErrServerClosed after Shutdown (Go: Serve).
    /// </summary>
    public GoError Serve()
    {
        while (true)
        {
            if (_shuttingDown)
            {
                return GoHttp.ErrServerClosed;
            }
            Span<PollEvent> pe = [new PollEvent { FD = _listenFD, Events = 1 /* POLLIN */ }];
            int pr = Posix.Poll(pe, 200);
            if (_shuttingDown)
            {
                return GoHttp.ErrServerClosed;
            }
            if (pr <= 0)
            {
                continue;
            }
            int c = Posix.Accept4(_listenFD, LinuxAbi.SOCK_CLOEXEC | 0x800 /* SOCK_NONBLOCK */);
            if (c < 0)
            {
                Errno e = Gvx.Host.HostErrno.FromResult(c);
                if (e is Errno.EAGAIN or Errno.EINTR or Errno.ECONNABORTED)
                {
                    continue;
                }
                return new GoError($"accept: {e.HostMessage()}");
            }
            var conn = new GoHttpConn(this, c);
            lock (_mu)
            {
                if (_shuttingDown)
                {
                    conn.Close();
                    return GoHttp.ErrServerClosed;
                }
                _conns.Add(conn);
            }
            var t = new Thread(() => ServeConn(conn)) { IsBackground = true, Name = "metricserver-http" };
            t.Start();
        }
    }

    /// <summary>
    /// Stops accepting, closes idle connections, and waits until active
    /// ones finish or ct is canceled (Go: Shutdown).
    /// </summary>
    public void Shutdown(CancellationToken ct)
    {
        _shuttingDown = true;
        CloseListener();
        while (true)
        {
            bool any = false;
            lock (_mu)
            {
                foreach (GoHttpConn c in _conns)
                {
                    if (c.Idle)
                    {
                        c.Shutdown();
                    }
                    any = true;
                }
            }
            if (!any || ct.IsCancellationRequested)
            {
                return;
            }
            Thread.Sleep(1);
        }
    }

    private void CloseListener()
    {
        lock (_mu)
        {
            if (_listenFD >= 0)
            {
                Posix.Close(_listenFD);
                _listenFD = -1;
                // Go's Unix listener unlinks its socket file on Close.
                if (_unlinkOnClose is { } p)
                {
                    try
                    {
                        File.Delete(p);
                    }
                    catch (IOException)
                    {
                    }
                    catch (UnauthorizedAccessException)
                    {
                    }
                }
            }
        }
    }

    private void ServeConn(GoHttpConn c)
    {
        try
        {
            while (true)
            {
                c.ReadDeadline = ReadTimeoutNs > 0 ? DateTime.UtcNow.Ticks + ReadTimeoutNs / 100 : 0;
                // Wait for the next request before starting its timeout.
                if (!c.Fill())
                {
                    return;
                }
                c.Idle = false;
                if (_shuttingDown)
                {
                    return;
                }
                c.ReadDeadline = ReadTimeoutNs > 0 ? DateTime.UtcNow.Ticks + ReadTimeoutNs / 100 : 0;
                GoHttpRequest? req = GoHttp.ReadRequest(c, out string? badRequest);
                if (req is null)
                {
                    if (badRequest is not null)
                    {
                        const string errorHeaders = "\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n";
                        c.WriteAll(Encoding.UTF8.GetBytes("HTTP/1.1 " + badRequest + errorHeaders + badRequest));
                    }
                    return;
                }
                c.WriteDeadline = WriteTimeoutNs > 0 ? DateTime.UtcNow.Ticks + WriteTimeoutNs / 100 : 0;
                req.Aborted = _closing.Token;
                var w = new GoHttpResponseWriter(c, req);
                Dispatch(w, req);
                GoError? err = w.Finish();
                c.WriteDeadline = 0;
                if (err is not null || w.CloseAfterReply || req.Close || _shuttingDown)
                {
                    return;
                }
                c.Idle = true;
            }
        }
        finally
        {
            lock (_mu)
            {
                _conns.Remove(c);
            }
            c.Close();
        }
    }

    // Go: ServeMux.ServeHTTP with findHandler.
    private void Dispatch(GoHttpResponseWriter w, GoHttpRequest r)
    {
        string escaped = r.EscapedPath;
        string path = GoHttp.CleanPath(escaped);
        if (path != escaped && r.Method != "CONNECT")
        {
            string u = r.RawQuery.Length != 0 ? path + "?" + r.RawQuery : path;
            GoHttp.Redirect(w, r, u, 307);
            return;
        }
        if (_exact.TryGetValue(path, out var h))
        {
            h(w, r);
        }
        else if (_root is not null)
        {
            _root(w, r);
        }
        else
        {
            GoHttp.Error(w, "404 page not found", 404);
        }
    }
}

/// <summary>Package-level helpers of the net/http subset.</summary>
internal static class GoHttp
{
    /// <summary>http.ErrServerClosed.</summary>
    public static readonly GoError ErrServerClosed = new("http: Server closed");

    public static string StatusText(int code) => code switch
    {
        200 => "OK",
        301 => "Moved Permanently",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "",
    };

    public static bool BodyAllowedForStatus(int status) =>
        !((status >= 100 && status <= 199) || status == 204 || status == 304);

    /// <summary>http.Error: a plain-text error body with nosniff.</summary>
    public static void Error(GoHttpResponseWriter w, string error, int code)
    {
        w.DelHeader("Content-Length");
        w.SetHeader("Content-Type", "text/plain; charset=utf-8");
        w.SetHeader("X-Content-Type-Options", "nosniff");
        w.WriteHeader(code);
        w.WriteString(error + "\n");
    }

    /// <summary>http.Redirect for an absolute path target.</summary>
    public static void Redirect(GoHttpResponseWriter w, GoHttpRequest r, string url, int code)
    {
        int q = url.IndexOf('?');
        string query = q < 0 ? "" : url[q..];
        string p = q < 0 ? url : url[..q];
        bool trailing = p.EndsWith('/');
        p = GoPath.Clean(p);
        if (trailing && !p.EndsWith('/'))
        {
            p += "/";
        }
        url = p + query;
        w.SetHeader("Location", HexEscapeNonASCII(url));
        if (r.Method is "GET" or "HEAD")
        {
            w.SetHeader("Content-Type", "text/html; charset=utf-8");
        }
        w.WriteHeader(code);
        if (r.Method == "GET")
        {
            // Go writes the body with Fprintln, which adds a second newline.
            w.WriteString("<a href=\"" + HtmlEscape(url) + "\">" + StatusText(code) + "</a>.\n\n");
        }
    }

    private static string HexEscapeNonASCII(string s)
    {
        byte[] b = Encoding.UTF8.GetBytes(s);
        var sb = new StringBuilder();
        foreach (byte c in b)
        {
            if (c >= 0x80)
            {
                sb.Append('%').Append(c.ToString("x2", CultureInfo.InvariantCulture));
            }
            else
            {
                sb.Append((char)c);
            }
        }
        return sb.ToString();
    }

    // Go: html.EscapeString as http.htmlReplacer applies it.
    private static string HtmlEscape(string s) =>
        s.Replace("&", "&amp;", StringComparison.Ordinal).Replace("<", "&lt;", StringComparison.Ordinal).Replace(">", "&gt;", StringComparison.Ordinal)
         .Replace("\"", "&#34;", StringComparison.Ordinal).Replace("'", "&#39;", StringComparison.Ordinal);

    /// <summary>Go: cleanPath in net/http.</summary>
    public static string CleanPath(string p)
    {
        if (p.Length == 0)
        {
            return "/";
        }
        if (p[0] != '/')
        {
            p = "/" + p;
        }
        string np = GoPath.Clean(p);
        if (p[^1] == '/' && np != "/")
        {
            np = p.Length == np.Length + 1 && p.StartsWith(np, StringComparison.Ordinal) ? p : np + "/";
        }
        return np;
    }

    /// <summary>textproto.CanonicalMIMEHeaderKey for valid keys.</summary>
    public static string CanonicalKey(string s)
    {
        foreach (char c in s)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c == '-' || "!#$%&'*+.^_`|~".Contains(c)))
            {
                return s;
            }
        }
        char[] a = s.ToCharArray();
        bool upper = true;
        for (int i = 0; i < a.Length; i++)
        {
            a[i] = upper ? char.ToUpperInvariant(a[i]) : char.ToLowerInvariant(a[i]);
            upper = a[i] == '-';
        }
        return new string(a);
    }

    /// <summary>http.DetectContentType for HTML and text; other bodies are octet streams.</summary>
    public static string DetectContentType(ReadOnlySpan<byte> data)
    {
        if (data.Length > 512)
        {
            data = data[..512];
        }
        int first = 0;
        while (first < data.Length && data[first] is (byte)'\t' or (byte)'\n' or 0x0c or (byte)'\r' or (byte)' ')
        {
            first++;
        }
        ReadOnlySpan<byte> rest = data[first..];
        foreach (string sig in s_htmlSigs)
        {
            if (rest.Length > sig.Length && rest[..sig.Length].Length == sig.Length)
            {
                bool ok = true;
                for (int i = 0; i < sig.Length && ok; i++)
                {
                    byte b = rest[i];
                    if (b is >= (byte)'a' and <= (byte)'z')
                    {
                        b -= 0x20;
                    }
                    ok = b == sig[i];
                }
                if (ok && rest[sig.Length] is (byte)' ' or (byte)'>')
                {
                    return "text/html; charset=utf-8";
                }
            }
        }
        foreach (byte b in data)
        {
            if (b <= 0x08 || b == 0x0b || (b >= 0x0e && b <= 0x1a) || (b >= 0x1c && b <= 0x1f))
            {
                return "application/octet-stream";
            }
        }
        return "text/plain; charset=utf-8";
    }

    private static readonly string[] s_htmlSigs =
    [
        "<!DOCTYPE HTML", "<HTML", "<HEAD", "<SCRIPT", "<IFRAME", "<H1", "<DIV", "<FONT", "<TABLE", "<A", "<STYLE", "<TITLE", "<B", "<BODY", "<BR", "<P", "<!--",
    ];

    /// <summary>url.ParseQuery: the values by key, and the first error.</summary>
    public static Dictionary<string, List<string>> ParseQuery(string query, out GoError? err)
    {
        var m = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        err = null;
        while (query.Length != 0)
        {
            int amp = query.IndexOf('&');
            string key = amp < 0 ? query : query[..amp];
            query = amp < 0 ? "" : query[(amp + 1)..];
            if (key.Contains(';'))
            {
                err ??= new GoError("invalid semicolon separator in query");
                continue;
            }
            if (key.Length == 0)
            {
                continue;
            }
            int eq = key.IndexOf('=');
            string value = eq < 0 ? "" : key[(eq + 1)..];
            if (eq >= 0)
            {
                key = key[..eq];
            }
            if (!Unescape(key, true, out string? k, out GoError? e1))
            {
                err ??= e1;
                continue;
            }
            if (!Unescape(value, true, out string? v, out GoError? e2))
            {
                err ??= e2;
                continue;
            }
            if (!m.TryGetValue(k!, out List<string>? list))
            {
                m[k!] = list = [];
            }
            list.Add(v!);
        }
        return m;
    }

    /// <summary>url.QueryUnescape (plus true) or url.PathUnescape-style unescaping of a path.</summary>
    public static bool Unescape(string s, bool query, out string? result, out GoError? err)
    {
        result = null;
        err = null;
        byte[] src = Encoding.UTF8.GetBytes(s);
        var dst = new List<byte>(src.Length);
        for (int i = 0; i < src.Length; i++)
        {
            byte c = src[i];
            if (c == '%')
            {
                if (i + 2 >= src.Length || !IsHex(src[i + 1]) || !IsHex(src[i + 2]))
                {
                    string bad = Encoding.UTF8.GetString(src, i, Math.Min(3, src.Length - i));
                    err = new GoError($"invalid URL escape {GoText.Quote(bad)}");
                    return false;
                }
                dst.Add((byte)((Hex(src[i + 1]) << 4) | Hex(src[i + 2])));
                i += 2;
            }
            else if (c == '+' && query)
            {
                dst.Add((byte)' ');
            }
            else
            {
                dst.Add(c);
            }
        }
        result = Encoding.UTF8.GetString([.. dst]);
        return true;
    }

    private static bool IsHex(byte c) => c is >= (byte)'0' and <= (byte)'9' or >= (byte)'a' and <= (byte)'f' or >= (byte)'A' and <= (byte)'F';

    private static int Hex(byte c) => c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10;

    private static bool IsTokenChar(char c) =>
        c > ' ' && c < 0x7f && !"()<>@,;:\\\"/[]?={}".Contains(c);

    // Reads a CRLF- or LF-terminated line; null at EOF before a newline.
    private static string? ReadLine(GoHttpConn c, ref int budget)
    {
        var b = new List<byte>();
        while (true)
        {
            int x = c.ReadByte();
            if (x < 0)
            {
                return null;
            }
            if (--budget < 0)
            {
                return null;
            }
            if (x == '\n')
            {
                if (b.Count > 0 && b[^1] == '\r')
                {
                    b.RemoveAt(b.Count - 1);
                }
                return Encoding.UTF8.GetString([.. b]);
            }
            b.Add((byte)x);
        }
    }

    /// <summary>
    /// Reads one request (Go: readRequest). Returns null at EOF, or with
    /// badRequest set to the status text Go replies with.
    /// </summary>
    public static GoHttpRequest? ReadRequest(GoHttpConn c, out string? badRequest)
    {
        badRequest = null;
        // Go: DefaultMaxHeaderBytes plus its 4096-byte slack.
        int budget = (1 << 20) + 4096;
        string? line = ReadLine(c, ref budget);
        // Go skips one leading empty line left from a previous request.
        if (line is { Length: 0 })
        {
            line = ReadLine(c, ref budget);
        }
        if (line is null)
        {
            badRequest = budget < 0 ? "431 Request Header Fields Too Large" : null;
            return null;
        }
        const string bad = "400 Bad Request";
        int sp1 = line.IndexOf(' ');
        int sp2 = sp1 < 0 ? -1 : line.IndexOf(' ', sp1 + 1);
        if (sp1 < 0 || sp2 < 0)
        {
            badRequest = bad;
            return null;
        }
        var req = new GoHttpRequest { Method = line[..sp1] };
        string target = line[(sp1 + 1)..sp2];
        string proto = line[(sp2 + 1)..];
        if (!ParseHTTPVersion(proto, out req.ProtoMajor, out req.ProtoMinor) || req.Method.Length == 0 || !req.Method.All(IsTokenChar))
        {
            badRequest = bad;
            return null;
        }
        // url.ParseRequestURI: origin form, or an absolute URL.
        if (target.StartsWith("http://", StringComparison.Ordinal) || target.StartsWith("https://", StringComparison.Ordinal))
        {
            int slash = target.IndexOf('/', target.IndexOf("//", StringComparison.Ordinal) + 2);
            target = slash < 0 ? "" : target[slash..];
        }
        else if (!target.StartsWith('/') && target != "*")
        {
            badRequest = bad;
            return null;
        }
        int qm = target.IndexOf('?');
        if (qm >= 0)
        {
            req.RawQuery = target[(qm + 1)..];
            target = target[..qm];
        }
        if (!Unescape(target, false, out string? path, out _))
        {
            badRequest = bad;
            return null;
        }
        req.Path = path!;
        req.EscapedPath = target;
        while (true)
        {
            string? h = ReadLine(c, ref budget);
            if (h is null)
            {
                badRequest = budget < 0 ? "431 Request Header Fields Too Large" : bad;
                return null;
            }
            if (h.Length == 0)
            {
                break;
            }
            int colon = h.IndexOf(':');
            if (colon <= 0 || h[..colon].Any(ch => !IsTokenChar(ch)))
            {
                badRequest = bad;
                return null;
            }
            string key = CanonicalKey(h[..colon]);
            if (!req.Header.TryGetValue(key, out List<string>? vs))
            {
                req.Header[key] = vs = [];
            }
            vs.Add(h[(colon + 1)..].Trim(' ', '\t'));
        }
        bool is11 = req.ProtoMajor == 1 && req.ProtoMinor >= 1;
        if (is11 && !req.Header.ContainsKey("Host") && req.Method != "CONNECT")
        {
            badRequest = "400 Bad Request: missing required Host header";
            return null;
        }
        string conn = req.Header.TryGetValue("Connection", out List<string>? cv) ? string.Join(",", cv) : "";
        bool hasClose = conn.Split(',').Any(t => t.Trim().Equals("close", StringComparison.OrdinalIgnoreCase));
        bool hasKeepAlive = conn.Split(',').Any(t => t.Trim().Equals("keep-alive", StringComparison.OrdinalIgnoreCase));
        req.Close = req.ProtoMajor < 1 || (req.ProtoMajor == 1 && req.ProtoMinor == 0 && !hasKeepAlive) || hasClose;
        // Discard a request body.
        if (req.Header.TryGetValue("Transfer-Encoding", out List<string>? te))
        {
            if (!te[0].Equals("chunked", StringComparison.OrdinalIgnoreCase))
            {
                badRequest = "501 Not Implemented";
                return null;
            }
            if (!DiscardChunked(c, ref budget))
            {
                badRequest = bad;
                return null;
            }
        }
        else if (req.Header.TryGetValue("Content-Length", out List<string>? cl))
        {
            if (!long.TryParse(cl[0], NumberStyles.None, CultureInfo.InvariantCulture, out long n))
            {
                badRequest = bad;
                return null;
            }
            for (long i = 0; i < n; i++)
            {
                if (c.ReadByte() < 0)
                {
                    return null;
                }
            }
        }
        return req;
    }

    private static bool DiscardChunked(GoHttpConn c, ref int budget)
    {
        while (true)
        {
            string? size = ReadLine(c, ref budget);
            if (size is null)
            {
                return false;
            }
            int semi = size.IndexOf(';');
            if (semi >= 0)
            {
                size = size[..semi];
            }
            if (!long.TryParse(size.Trim(), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out long n))
            {
                return false;
            }
            if (n == 0)
            {
                // Trailers end with an empty line.
                while (ReadLine(c, ref budget) is { Length: > 0 })
                {
                }
                return true;
            }
            for (long i = 0; i < n + 2; i++)
            {
                if (c.ReadByte() < 0)
                {
                    return false;
                }
            }
        }
    }

    private static bool ParseHTTPVersion(string v, out int major, out int minor)
    {
        major = minor = 0;
        switch (v)
        {
            case "HTTP/1.1":
                major = minor = 1;
                return true;
            case "HTTP/1.0":
                major = 1;
                return true;
        }
        if (!v.StartsWith("HTTP/", StringComparison.Ordinal) || v.Length != 8 || v[6] != '.' ||
            !char.IsAsciiDigit(v[5]) || !char.IsAsciiDigit(v[7]))
        {
            return false;
        }
        major = v[5] - '0';
        minor = v[7] - '0';
        return true;
    }
}
