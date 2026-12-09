// The HTTPS server of webhook/pkg/cli (startWebhookHTTPS): Go's
// http.Server with a TLS certificate and a ServeMux whose "/" pattern sends
// every request to injector.Admit. This is the HTTP/1.1 subset of net/http
// the handler reaches: keep-alive, Content-Length and chunked request
// bodies, Expect: 100-continue, Go's response framing (the sniffed
// Content-Type, Content-Length when the body fits the 2048-byte buffer,
// chunked otherwise), and a dropped connection when the handler panics.
// TLS offers only http/1.1 through ALPN (docs/port/divergences.md).

using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Gvx.Runsc.Metricserver;

namespace Gvx.Webhook;

/// <summary>An HTTPS server that serves a handler of request bodies (Go: http.Server.ListenAndServeTLS).</summary>
internal sealed class WebhookServer : IDisposable
{
    // Go: bufferBeforeChunkingSize.
    private const int BufferBeforeChunking = 2048;

    private readonly X509Certificate2 _cert;
    private readonly Func<byte[], (int Status, byte[] Body)> _handler;
    private Socket? _listener;
    private volatile bool _closed;

    public WebhookServer(X509Certificate2 cert, Func<byte[], (int Status, byte[] Body)> handler)
    {
        _cert = cert;
        _handler = handler;
    }

    /// <summary>The bound address after Listen.</summary>
    public IPEndPoint? LocalEndPoint => _listener?.LocalEndPoint as IPEndPoint;

    /// <summary>Listens on host:port. Returns Go's *net.OpError text on failure.</summary>
    public string? Listen(string host, int port)
    {
        string addr = host.Contains(':', StringComparison.Ordinal) ? $"[{host}]:{port}" : $"{host}:{port}";
        IPAddress ip;
        if (host.Length == 0)
        {
            ip = IPAddress.IPv6Any;
        }
        else if (!IPAddress.TryParse(host, out ip!))
        {
            try
            {
                ip = Dns.GetHostAddresses(host).First();
            }
            catch (Exception e) when (e is SocketException or InvalidOperationException)
            {
                return $"listen tcp: lookup {host}: no such host";
            }
        }
        if (port is < 0 or > 65535)
        {
            return $"listen tcp: address {port.ToString(CultureInfo.InvariantCulture)}: invalid port";
        }
        var s = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            if (ip.Equals(IPAddress.IPv6Any))
            {
                s.DualMode = true;
            }
            s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            s.Bind(new IPEndPoint(ip, port));
            s.Listen(4096);
        }
        catch (SocketException e)
        {
            s.Dispose();
            string what = e.SocketErrorCode switch
            {
                SocketError.AddressAlreadyInUse => "bind: address already in use",
                SocketError.AddressNotAvailable => "bind: cannot assign requested address",
                SocketError.AccessDenied => "bind: permission denied",
                _ => "bind: " + e.Message,
            };
            return $"listen tcp {addr}: {what}";
        }
        _listener = s;
        return null;
    }

    /// <summary>Accepts connections until Dispose, serving each on its own thread.</summary>
    public void Serve()
    {
        Socket l = _listener ?? throw new InvalidOperationException("not listening");
        while (!_closed)
        {
            Socket c;
            try
            {
                c = l.Accept();
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
                if (_closed)
                {
                    return;
                }
                continue;
            }
            var t = new Thread(() => ServeConn(c)) { IsBackground = true, Name = "webhook-conn" };
            t.Start();
        }
    }

    private void ServeConn(Socket sock)
    {
        using var ns = new NetworkStream(sock, ownsSocket: true);
        using var tls = new SslStream(ns, leaveInnerStreamOpen: false);
        try
        {
            tls.AuthenticateAsServer(new SslServerAuthenticationOptions
            {
                ServerCertificate = _cert,
                ApplicationProtocols = [SslApplicationProtocol.Http11],
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                ClientCertificateRequired = false,
            });
            var r = new BufferedReader(tls);
            while (true)
            {
                Request? req = ReadRequest(r, out string? bad);
                if (req is null)
                {
                    if (bad is not null)
                    {
                        Write(tls, Encoding.ASCII.GetBytes($"HTTP/1.1 {bad}\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n{bad}"));
                    }
                    return;
                }
                if (req.ExpectContinue && req.Is11)
                {
                    Write(tls, "HTTP/1.1 100 Continue\r\n\r\n"u8.ToArray());
                }
                if (!ReadBody(r, req))
                {
                    return;
                }
                (int status, byte[] body) result;
                try
                {
                    result = _handler(req.Body);
                }
                catch (WebhookPanicException e)
                {
                    Log.Warningf($"http: panic serving {sock.RemoteEndPoint}: {e.Message}");
                    return;
                }
                bool close = req.Close;
                Write(tls, Frame(req, result.status, result.body, ref close));
                if (close)
                {
                    return;
                }
            }
        }
        catch (Exception e) when (e is IOException or AuthenticationException or SocketException or ObjectDisposedException)
        {
            // Go logs TLS handshake errors and drops the connection.
        }
    }

    private static void Write(Stream s, byte[] b)
    {
        s.Write(b);
        s.Flush();
    }

    // Go: response framing of a handler that wrote one body with WriteHeader then Write.
    private static byte[] Frame(Request req, int status, byte[] body, ref bool close)
    {
        bool chunked = false;
        string contentLength = "";
        if (body.Length <= BufferBeforeChunking)
        {
            contentLength = body.Length.ToString(CultureInfo.InvariantCulture);
        }
        else if (req.Is11)
        {
            chunked = true;
        }
        else
        {
            close = true;
        }
        var sb = new StringBuilder();
        sb.Append(req.Is11 ? "HTTP/1.1 " : "HTTP/1.0 ").Append(status.ToString(CultureInfo.InvariantCulture)).Append(' ').Append(StatusText(status)).Append("\r\n");
        sb.Append("Date: ").Append(DateTime.UtcNow.ToString("ddd, dd MMM yyyy HH:mm:ss", CultureInfo.InvariantCulture)).Append(" GMT\r\n");
        if (contentLength.Length != 0)
        {
            sb.Append("Content-Length: ").Append(contentLength).Append("\r\n");
        }
        if (body.Length > 0)
        {
            sb.Append("Content-Type: ").Append(GoHttp.DetectContentType(body)).Append("\r\n");
        }
        if (close && req.Is11)
        {
            sb.Append("Connection: close\r\n");
        }
        if (chunked)
        {
            sb.Append("Transfer-Encoding: chunked\r\n");
        }
        sb.Append("\r\n");
        var ms = new MemoryStream();
        ms.Write(Encoding.ASCII.GetBytes(sb.ToString()));
        if (chunked)
        {
            ms.Write(Encoding.ASCII.GetBytes(body.Length.ToString("x", CultureInfo.InvariantCulture) + "\r\n"));
            ms.Write(body);
            ms.Write("\r\n0\r\n\r\n"u8);
        }
        else
        {
            ms.Write(body);
        }
        return ms.ToArray();
    }

    private static string StatusText(int code) => code switch
    {
        200 => "OK",
        400 => "Bad Request",
        500 => "Internal Server Error",
        _ => "status code " + code.ToString(CultureInfo.InvariantCulture),
    };

    private sealed class Request
    {
        public bool Is11;
        public bool Close;
        public bool ExpectContinue;
        public long ContentLength = -1;
        public bool Chunked;
        public byte[] Body = [];
    }

    private sealed class BufferedReader(Stream s)
    {
        private readonly byte[] _buf = new byte[4096];
        private int _pos;
        private int _len;

        public int ReadByte()
        {
            if (_pos == _len)
            {
                _len = s.Read(_buf);
                _pos = 0;
                if (_len <= 0)
                {
                    _len = 0;
                    return -1;
                }
            }
            return _buf[_pos++];
        }

        // A line without its CRLF or LF; null at EOF or past the limit.
        public string? ReadLine(int limit = 1 << 20)
        {
            var sb = new StringBuilder();
            while (true)
            {
                int c = ReadByte();
                if (c < 0)
                {
                    return null;
                }
                if (c == '\n')
                {
                    if (sb.Length > 0 && sb[^1] == '\r')
                    {
                        sb.Length--;
                    }
                    return sb.ToString();
                }
                if (sb.Length >= limit)
                {
                    return null;
                }
                sb.Append((char)c);
            }
        }

        public bool ReadFull(Span<byte> dst)
        {
            for (int i = 0; i < dst.Length; i++)
            {
                int c = ReadByte();
                if (c < 0)
                {
                    return false;
                }
                dst[i] = (byte)c;
            }
            return true;
        }
    }

    // Go: readRequest, for the parts the handler and the framing use.
    private static Request? ReadRequest(BufferedReader r, out string? bad)
    {
        bad = null;
        string? line = r.ReadLine();
        if (line is null)
        {
            return null;
        }
        string[] parts = line.Split(' ');
        if (parts.Length != 3 || parts[0].Length == 0)
        {
            bad = "400 Bad Request";
            return null;
        }
        var req = new Request();
        switch (parts[2])
        {
            case "HTTP/1.1":
                req.Is11 = true;
                break;
            case "HTTP/1.0":
                req.Close = true;
                break;
            default:
                bad = "505 HTTP Version Not Supported";
                return null;
        }
        var connection = new List<string>();
        while (true)
        {
            string? h = r.ReadLine();
            if (h is null)
            {
                return null;
            }
            if (h.Length == 0)
            {
                break;
            }
            int colon = h.IndexOf(':');
            if (colon <= 0)
            {
                bad = "400 Bad Request";
                return null;
            }
            string key = h[..colon].Trim().ToLowerInvariant();
            string value = h[(colon + 1)..].Trim(' ', '\t');
            switch (key)
            {
                case "content-length":
                    if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out req.ContentLength))
                    {
                        bad = "400 Bad Request";
                        return null;
                    }
                    break;
                case "transfer-encoding":
                    if (!value.Equals("chunked", StringComparison.OrdinalIgnoreCase))
                    {
                        bad = "501 Not Implemented";
                        return null;
                    }
                    req.Chunked = true;
                    break;
                case "connection":
                    connection.AddRange(value.Split(',').Select(v => v.Trim().ToLowerInvariant()));
                    break;
                case "expect":
                    req.ExpectContinue = value.Equals("100-continue", StringComparison.OrdinalIgnoreCase);
                    break;
            }
        }
        if (req.Is11)
        {
            req.Close = connection.Contains("close");
        }
        else
        {
            req.Close = !connection.Contains("keep-alive");
        }
        return req;
    }

    private static bool ReadBody(BufferedReader r, Request req)
    {
        if (req.Chunked)
        {
            var ms = new MemoryStream();
            while (true)
            {
                string? sizeLine = r.ReadLine();
                if (sizeLine is null)
                {
                    return false;
                }
                int semi = sizeLine.IndexOf(';');
                if (semi >= 0)
                {
                    sizeLine = sizeLine[..semi];
                }
                if (!long.TryParse(sizeLine.Trim(), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out long n) || n < 0)
                {
                    return false;
                }
                if (n == 0)
                {
                    // Trailers end with an empty line.
                    while (true)
                    {
                        string? t = r.ReadLine();
                        if (t is null)
                        {
                            return false;
                        }
                        if (t.Length == 0)
                        {
                            break;
                        }
                    }
                    req.Body = ms.ToArray();
                    return true;
                }
                byte[] chunk = new byte[n];
                if (!r.ReadFull(chunk) || r.ReadLine() is not "")
                {
                    return false;
                }
                ms.Write(chunk);
            }
        }
        if (req.ContentLength > 0)
        {
            req.Body = new byte[req.ContentLength];
            return r.ReadFull(req.Body);
        }
        return true;
    }

    public void Dispose()
    {
        _closed = true;
        _listener?.Dispose();
    }
}
