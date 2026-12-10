// HTTP egress proxy: one proxied guest connection. This is a C#-only
// feature with no Go source; see docs/port/http-proxy.md.
//
// A session runs two pumps. The request pump (the calling thread) parses
// each request, decides it, rewrites its head when a rule edits headers,
// and streams its body upstream. The response pump (its own thread) relays
// responses in request order. Synthetic responses (denials and errors)
// travel through the same queue, so pipelined requests keep their order.
// Bytes the proxy does not change are relayed unchanged, so header order,
// case, and spacing survive.

using System.Buffers;
using System.Text;

namespace Gvx.Netbackend.HttpProxy;

/// <summary>An open upstream connection.</summary>
internal sealed class Upstream : IDisposable
{
    public required Stream Stream;
    public required HttpReader Reader;
    public required string Host;
    public required int Port;
    public Action? CloseWrite;
    public volatile bool Dead;

    public void Dispose()
    {
        try
        {
            Stream.Dispose();
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException or InvalidOperationException)
        {
        }
        Reader.Dispose();
    }
}

/// <summary>Opens upstream connections for a session; returns null and a reason on failure.</summary>
internal delegate Upstream? UpstreamConnector(string host, int port, out string reason);

/// <summary>Holds the current policy of a proxy; replacing it is atomic.</summary>
public sealed class HttpPolicyBox(CompiledHttpPolicy policy)
{
    private CompiledHttpPolicy _current = policy;

    /// <summary>The current policy.</summary>
    public CompiledHttpPolicy Current
    {
        get => Volatile.Read(ref _current);
        set => Volatile.Write(ref _current, value);
    }
}

/// <summary>The fixed parameters of one session.</summary>
internal sealed class SessionOptions
{
    /// <summary>The live policy; a replacement applies from the next request.</summary>
    public required HttpPolicyBox Box;

    /// <summary>The current policy.</summary>
    public CompiledHttpPolicy Policy => Box.Current;

    public required HttpScheme Scheme;

    /// <summary>The host every request must name (SNI or CONNECT), or null.</summary>
    public byte[]? FixedHost;

    /// <summary>The destination port, or -1 for an explicit proxy session that takes ports from targets.</summary>
    public int Port;

    /// <summary>Whether requests come in proxy (absolute) form.</summary>
    public bool Explicit;

    public required UpstreamConnector Connect;
    public IHttpAuditSink? Audit;

    /// <summary>Receives unexpected failures, or null.</summary>
    public Action<string>? Diagnostics;

    /// <summary>Sets the guest read deadline (UTC; default clears), or null.</summary>
    public Action<DateTime>? SetReadDeadline;

    /// <summary>Half-closes the guest side, or null.</summary>
    public Action? CloseGuestWrite;
}

/// <summary>One proxied guest connection.</summary>
internal sealed class HttpSession
{
    private const int IdleSeconds = 300;

    private sealed class Pending
    {
        public byte[]? Synthetic;
        public bool CloseAfter;
        public Upstream? Up;
        public bool HeadRequest;
        public bool Upgrade;
        public int UpgradeResult;
    }

    private readonly SessionOptions _o;
    private readonly Stream _guest;
    private readonly HttpReader _reader;
    private readonly RequestHead _head;
    private readonly Queue<Pending> _queue = new();
    private readonly object _mu = new();
    private bool _requestsDone;
    private bool _aborted;
    private int _inFlight;
    private Upstream? _up;
    private readonly List<Upstream> _ups = [];

    public HttpSession(Stream guest, SessionOptions o, HttpReader? reader = null)
    {
        _guest = guest;
        _o = o;
        _reader = reader ?? new HttpReader(guest, o.Policy.Limits.MaxHeaderBytes + o.Policy.Limits.MaxRequestLine + 16);
        _head = new RequestHead(o.Policy.Limits.MaxHeaders);
    }

    /// <summary>Serves the connection until it ends; closes nothing it does not own.</summary>
    public void Run()
    {
        var t = new Thread(ResponsePump, 256 << 10) { IsBackground = true, Name = "gvx-http-resp" };
        t.UnsafeStart();
        try
        {
            RequestPump();
        }
        catch (Exception e)
        {
            // Any failure (I/O or a bug) ends this connection only.
            Report(_o.Diagnostics, e);
            Abort();
        }
        finally
        {
            lock (_mu)
            {
                _requestsDone = true;
                Monitor.PulseAll(_mu);
            }
        }
        t.Join();
        foreach (Upstream u in _ups)
        {
            u.Dispose();
        }
        _reader.Dispose();
    }

    /// <summary>Reports an unexpected failure; I/O errors are normal ends of connections.</summary>
    internal static void Report(Action<string>? sink, Exception e)
    {
        if (sink is not null)
        {
            sink($"http proxy: connection failed: {e.GetType().Name}: {e.Message}");
        }
    }

    private static bool IsIO(Exception e) => e is IOException or ObjectDisposedException or InvalidOperationException or System.Security.Authentication.AuthenticationException;

    private void Abort()
    {
        lock (_mu)
        {
            _aborted = true;
            Monitor.PulseAll(_mu);
        }
        // Unblock a pump that waits in a read.
        try
        {
            _guest.Dispose();
        }
        catch (Exception e) when (IsIO(e))
        {
        }
        foreach (Upstream u in _ups.ToArray())
        {
            u.Dead = true;
            try
            {
                u.Stream.Dispose();
            }
            catch (Exception e) when (IsIO(e))
            {
            }
        }
    }

    private void Enqueue(Pending p)
    {
        lock (_mu)
        {
            _queue.Enqueue(p);
            _inFlight++;
            Monitor.PulseAll(_mu);
        }
    }

    // Waits until every queued response has been relayed. Returns false when the session aborted.
    private bool WaitDrained()
    {
        lock (_mu)
        {
            while (_inFlight > 0 && !_aborted)
            {
                Monitor.Wait(_mu);
            }
            return !_aborted;
        }
    }

    private void EnqueueError(int status, string reason, bool keepAlive = false)
    {
        Audit("error", status, reason, null);
        Enqueue(new Pending { Synthetic = ErrorResponse(status, reason), CloseAfter = !keepAlive });
    }

    internal static byte[] ErrorResponse(int status, string reason)
    {
        string body = reason + "\n";
        return Encoding.ASCII.GetBytes($"HTTP/1.1 {status} {HttpSyntax.Reason(status)}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {body.Length}\r\nConnection: close\r\nX-Gvx-Policy: error\r\n\r\n{body}");
    }

    private void Audit(string action, int status, string reason, HttpRule? rule)
    {
        IHttpAuditSink? sink = _o.Audit;
        HttpAuditMode mode = _o.Policy.Audit;
        if (sink is null || mode == HttpAuditMode.None || (mode == HttpAuditMode.Deny && action == "allow"))
        {
            return;
        }
        AuditCold(sink, action, status, reason, rule);
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private void AuditCold(IHttpAuditSink sink, string action, int status, string reason, HttpRule? rule)
    {
        byte[] buf = _reader.Buffer;
        RequestHead h = _head;
        bool parsed = h.HeadLength != 0;
        string path = parsed ? Encoding.Latin1.GetString(h.Path(buf)[..Math.Min(h.PathLength == 0 && h.Form == TargetForm.Asterisk ? 1 : h.PathLength, 256)]) : "";
        sink.Record(new HttpAuditRecord(
            action,
            _o.Scheme == HttpScheme.Https ? "https" : "http",
            parsed ? Encoding.Latin1.GetString(h.Method(buf)) : "",
            parsed ? Encoding.Latin1.GetString(h.HostSpan) : _o.FixedHost is null ? "" : Encoding.Latin1.GetString(_o.FixedHost),
            _o.Port >= 0 ? _o.Port : parsed ? (h.Port < 0 ? 80 : h.Port) : 0,
            path,
            rule?.Name ?? (action == "error" ? "" : "default"),
            status,
            reason));
    }

    private void RequestPump()
    {
        bool first = true;
        HttpLimits limits = _o.Policy.Limits;
        while (true)
        {
            _o.SetReadDeadline?.Invoke(DateTime.UtcNow.AddSeconds(first ? limits.HeaderTimeoutSeconds : IdleSeconds));
            first = false;
            _head.HeadLength = 0;
            HeadError e = HeadParser.ParseRequest(_reader, _head, limits);
            _o.SetReadDeadline?.Invoke(default);
            if (e.IsError)
            {
                _head.HeadLength = 0;
                EnqueueError(e.Status, e.Reason);
                return;
            }
            if (_head.HeadLength == 0)
            {
                return;
            }
            if (!HandleRequest())
            {
                return;
            }
        }
    }

    // Decides and forwards one parsed request. Returns false when the connection ends.
    private bool HandleRequest()
    {
        RequestHead h = _head;
        byte[] buf = _reader.Buffer;
        if (h.Form == TargetForm.Authority)
        {
            EnqueueError(405, "CONNECT is accepted only by the explicit proxy, as the first request");
            return false;
        }
        if (_o.Explicit && h.Form != TargetForm.Absolute)
        {
            EnqueueError(400, "proxy requests need an absolute target");
            return false;
        }
        if (h.Form == TargetForm.Absolute && (h.HttpsAbsolute != (_o.Scheme == HttpScheme.Https)))
        {
            EnqueueError(400, "the target scheme differs from the connection");
            return false;
        }
        int port;
        if (_o.Port < 0)
        {
            port = h.Port < 0 ? 80 : h.Port;
        }
        else
        {
            if (h.Port >= 0 && h.Port != _o.Port)
            {
                EnqueueError(421, "the Host port differs from the connection");
                return false;
            }
            port = _o.Port;
        }
        if (_o.FixedHost is not null && !h.HostSpan.SequenceEqual(_o.FixedHost))
        {
            EnqueueError(421, _o.Scheme == HttpScheme.Https ? "the Host differs from the TLS server name" : "the Host differs from the CONNECT target");
            return false;
        }
        var view = new HttpRequestView(_o.Scheme, h.Method(buf), h.HostSpan, port, h.Path(buf), new HttpHeaderView(buf, h.Headers.AsSpan(0, h.HeaderCount)));
        HttpDecision d = _o.Policy.Decide(view);
        if (d.Action == HttpAction.Deny)
        {
            HttpRule? r = d.Rule;
            Audit("deny", r?.Status ?? _o.Policy.DenyStatus, "", r);
            bool keep = h.Body == BodyKind.None && h.KeepAlive && !h.Websocket;
            byte[] resp = r is null ? (keep ? _o.Policy.DenyKeepAlive : _o.Policy.DenyClose) : (keep ? r.DenyKeepAlive : r.DenyClose);
            _reader.Start = h.HeadLength;
            Enqueue(new Pending { Synthetic = resp, CloseAfter = !keep });
            return keep;
        }
        Audit("allow", 0, "", d.Rule);
        Upstream? up = UpstreamFor(port);
        if (up is null)
        {
            return false;
        }
        WriteHead(up.Stream, d.Rule);
        _reader.Start = h.HeadLength;
        var p = new Pending { Up = up, HeadRequest = h.IsMethod(buf, "HEAD"u8), Upgrade = h.Websocket };
        bool keepAlive = h.KeepAlive;
        Enqueue(p);
        switch (h.Body)
        {
            case BodyKind.Length:
                if (!_reader.CopyTo(up.Stream, h.ContentLength))
                {
                    throw new IOException("request body ended early");
                }
                break;
            case BodyKind.Chunked:
                if (ChunkCopy.Copy(_reader, up.Stream, true, _o.Policy.Limits.MaxHeaderBytes) is { } cerr)
                {
                    throw new IOException(cerr);
                }
                break;
        }
        up.Stream.Flush();
        if (p.Upgrade)
        {
            lock (_mu)
            {
                while (p.UpgradeResult == 0 && !_aborted)
                {
                    Monitor.Wait(_mu);
                }
            }
            if (p.UpgradeResult == 1)
            {
                _reader.CopyAllTo(up.Stream);
                up.Stream.Flush();
                up.CloseWrite?.Invoke();
                return false;
            }
        }
        return keepAlive;
    }

    private Upstream? UpstreamFor(int port)
    {
        byte[] host = _head.Host;
        int hostLen = _head.HostLength;
        Upstream? cur = _up;
        if (cur is not null && !cur.Dead && cur.Port == port && Encoding.ASCII.GetByteCount(cur.Host) == hostLen && SameHost(cur.Host, host.AsSpan(0, hostLen)))
        {
            return cur;
        }
        if (cur is not null)
        {
            if (!WaitDrained())
            {
                return null;
            }
            _up = null;
        }
        string hostStr = Encoding.ASCII.GetString(host, 0, hostLen);
        Upstream? up = _o.Connect(hostStr, port, out string reason);
        if (up is null)
        {
            EnqueueError(502, reason);
            return null;
        }
        lock (_mu)
        {
            if (_aborted)
            {
                up.Dispose();
                return null;
            }
            _ups.Add(up);
        }
        _up = up;
        return up;
    }

    private static bool SameHost(string a, ReadOnlySpan<byte> b)
    {
        for (int i = 0; i < b.Length; i++)
        {
            if (a[i] != b[i])
            {
                return false;
            }
        }
        return true;
    }

    // Writes the request head upstream: unchanged when nothing edits it,
    // otherwise rebuilt field by field.
    private void WriteHead(Stream dst, HttpRule? rule)
    {
        RequestHead h = _head;
        byte[] buf = _reader.Buffer;
        bool proxyFields = _o.Explicit;
        bool edits = rule is not null && rule.Edits;
        if (!edits && !h.StripH2c && !proxyFields && h.Form == TargetForm.Origin)
        {
            dst.Write(buf, 0, h.HeadLength);
            return;
        }
        int extra = 64;
        if (rule is not null)
        {
            foreach (HttpHeaderEdit e in rule.Set)
            {
                extra += e.Line.Length;
            }
            foreach (HttpHeaderEdit e in rule.Add)
            {
                extra += e.Line.Length;
            }
        }
        byte[] outb = ArrayPool<byte>.Shared.Rent(h.HeadLength + extra);
        try
        {
            int n = 0;
            int lineStart = h.MethodStart;
            if (h.Form == TargetForm.Absolute)
            {
                // Origin form upstream: method, path and query, version.
                Copy(buf.AsSpan(h.MethodStart, h.MethodLength + 1), outb, ref n);
                Copy(buf.AsSpan(h.PathStart, h.QueryEnd - h.PathStart), outb, ref n);
                int verStart = h.TargetStart + h.TargetLength;
                int lineEnd = h.HeaderCount > 0 ? h.Headers[0].LineStart : h.HeadLength - 2;
                Copy(buf.AsSpan(verStart, lineEnd - verStart), outb, ref n);
            }
            else
            {
                int lineEnd = h.HeaderCount > 0 ? h.Headers[0].LineStart : h.HeadLength - 2;
                Copy(buf.AsSpan(lineStart, lineEnd - lineStart), outb, ref n);
            }
            ulong setDone = 0;
            for (int i = 0; i < h.HeaderCount; i++)
            {
                ref HeaderRange f = ref h.Headers[i];
                ReadOnlySpan<byte> name = buf.AsSpan(f.NameStart, f.NameLength);
                if (proxyFields && (Ascii.EqualsIgnoreCase(name, "proxy-connection"u8) || Ascii.EqualsIgnoreCase(name, "proxy-authorization"u8)))
                {
                    continue;
                }
                if (h.StripH2c)
                {
                    if (Ascii.EqualsIgnoreCase(name, "upgrade"u8) || Ascii.EqualsIgnoreCase(name, "http2-settings"u8))
                    {
                        continue;
                    }
                    if (Ascii.EqualsIgnoreCase(name, "connection"u8))
                    {
                        CopyConnectionWithoutUpgrade(buf, in f, outb, ref n);
                        continue;
                    }
                }
                if (rule is not null)
                {
                    if (Contains(rule.Remove, name))
                    {
                        continue;
                    }
                    int si = IndexOf(rule.Set, name);
                    if (si >= 0)
                    {
                        if ((setDone & (1UL << si)) == 0)
                        {
                            setDone |= 1UL << si;
                            Copy(rule.Set[si].Line, outb, ref n);
                        }
                        continue;
                    }
                }
                Copy(buf.AsSpan(f.LineStart, f.LineEnd - f.LineStart), outb, ref n);
            }
            if (rule is not null)
            {
                for (int i = 0; i < rule.Set.Length; i++)
                {
                    if ((setDone & (1UL << i)) == 0)
                    {
                        Copy(rule.Set[i].Line, outb, ref n);
                    }
                }
                foreach (HttpHeaderEdit e in rule.Add)
                {
                    Copy(e.Line, outb, ref n);
                }
            }
            Copy("\r\n"u8, outb, ref n);
            dst.Write(outb, 0, n);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(outb);
        }
    }

    // Copies a Connection field without the h2c upgrade tokens; drops it when none remain.
    private static void CopyConnectionWithoutUpgrade(byte[] buf, in HeaderRange f, byte[] outb, ref int n)
    {
        int start = n + (f.ValueStart - f.LineStart);
        int tn = HeadParser.WithoutUpgradeTokens(buf.AsSpan(f.ValueStart, f.ValueLength), outb.AsSpan(start));
        if (tn > 0)
        {
            buf.AsSpan(f.LineStart, f.ValueStart - f.LineStart).CopyTo(outb.AsSpan(n));
            n = start + tn;
            Copy("\r\n"u8, outb, ref n);
        }
    }

    private static void Copy(ReadOnlySpan<byte> src, byte[] dst, ref int n)
    {
        src.CopyTo(dst.AsSpan(n));
        n += src.Length;
    }

    private static bool Contains(byte[][] names, ReadOnlySpan<byte> name)
    {
        foreach (byte[] x in names)
        {
            if (Ascii.EqualsIgnoreCase(x, name))
            {
                return true;
            }
        }
        return false;
    }

    private static int IndexOf(HttpHeaderEdit[] edits, ReadOnlySpan<byte> name)
    {
        for (int i = 0; i < edits.Length; i++)
        {
            if (Ascii.EqualsIgnoreCase(edits[i].Name, name))
            {
                return i;
            }
        }
        return -1;
    }

    private Pending? Next()
    {
        lock (_mu)
        {
            while (_queue.Count == 0 && !_requestsDone && !_aborted)
            {
                Monitor.Wait(_mu);
            }
            return _aborted || _queue.Count == 0 ? null : _queue.Dequeue();
        }
    }

    private void Done(Pending p)
    {
        lock (_mu)
        {
            _inFlight--;
            Monitor.PulseAll(_mu);
        }
    }

    private void SetUpgrade(Pending p, int result)
    {
        lock (_mu)
        {
            p.UpgradeResult = result;
            Monitor.PulseAll(_mu);
        }
    }

    private void ResponsePump()
    {
        var rh = new ResponseHead();
        bool closeGuest = true;
        try
        {
            while (true)
            {
                Pending? p = Next();
                if (p is null)
                {
                    break;
                }
                if (p.Synthetic is not null)
                {
                    _guest.Write(p.Synthetic);
                    _guest.Flush();
                    Done(p);
                    if (p.CloseAfter)
                    {
                        break;
                    }
                    continue;
                }
                if (!Relay(p, rh))
                {
                    break;
                }
            }
        }
        catch (Exception e)
        {
            // Any failure (I/O or a bug) ends this connection only.
            Report(_o.Diagnostics, e);
        }
        finally
        {
            if (closeGuest)
            {
                try
                {
                    _guest.Flush();
                    _o.CloseGuestWrite?.Invoke();
                }
                catch (Exception e) when (IsIO(e))
                {
                }
                Abort();
            }
        }
    }

    // Relays one response (and any 1xx before it). Returns false when the connection ends.
    private bool Relay(Pending p, ResponseHead rh)
    {
        Upstream up = p.Up!;
        int limit = _o.Policy.Limits.MaxHeaderBytes;
        bool wrote = false;
        while (true)
        {
            if (!ResponseParser.Parse(up.Reader, rh, p.HeadRequest, limit, out string reason))
            {
                if (p.Upgrade)
                {
                    SetUpgrade(p, 2);
                }
                if (!wrote)
                {
                    Audit("error", 502, reason, null);
                    _guest.Write(ErrorResponse(502, reason));
                }
                return false;
            }
            _guest.Write(up.Reader.Buffer, 0, rh.HeadLength);
            wrote = true;
            up.Reader.Start = rh.HeadLength;
            if (rh.Status == 101)
            {
                if (!p.Upgrade)
                {
                    return false;
                }
                SetUpgrade(p, 1);
                _guest.Flush();
                up.Reader.CopyAllTo(_guest);
                return false;
            }
            if (rh.Status >= 200)
            {
                break;
            }
            _guest.Flush();
        }
        if (p.Upgrade)
        {
            SetUpgrade(p, 2);
        }
        switch (rh.Body)
        {
            case BodyKind.Length:
                if (!up.Reader.CopyTo(_guest, rh.ContentLength))
                {
                    return false;
                }
                break;
            case BodyKind.Chunked:
                if (ChunkCopy.Copy(up.Reader, _guest, false, limit) is not null)
                {
                    return false;
                }
                break;
            case BodyKind.Close:
                up.Reader.CopyAllTo(_guest);
                return false;
        }
        _guest.Flush();
        if (rh.Close)
        {
            up.Dead = true;
        }
        Done(p);
        return true;
    }
}

/// <summary>Relays a chunked body verbatim while checking its framing.</summary>
internal static class ChunkCopy
{
    private const int MaxChunkLine = 4096;

    /// <summary>Copies one chunked body from r to dst. Returns an error text, or null.</summary>
    public static string? Copy(HttpReader r, Stream dst, bool strictTrailers, int maxTrailerBytes)
    {
        while (true)
        {
            int lf = r.FindLineEnd(MaxChunkLine);
            if (lf < 0)
            {
                return "malformed chunk size line";
            }
            byte[] buf = r.Buffer;
            if (lf == r.Start || buf[lf - 1] != (byte)'\r' || !HeadParser.TryParseChunkSize(buf.AsSpan(r.Start, lf - 1 - r.Start), out long size))
            {
                return "malformed chunk size line";
            }
            dst.Write(buf, r.Start, lf + 1 - r.Start);
            r.Start = lf + 1;
            if (size == 0)
            {
                break;
            }
            if (!r.CopyTo(dst, size))
            {
                return "chunked body ended early";
            }
            lf = r.FindLineEnd(2);
            if (lf != r.Start + 1 || r.Buffer[r.Start] != (byte)'\r')
            {
                return "chunk data does not end in CRLF";
            }
            dst.Write("\r\n"u8);
            r.Start = lf + 1;
        }
        int total = 0;
        while (true)
        {
            int lf = r.FindLineEnd(MaxChunkLine);
            if (lf < 0)
            {
                return "malformed trailer";
            }
            byte[] buf = r.Buffer;
            if (lf == r.Start || buf[lf - 1] != (byte)'\r')
            {
                return "trailer line does not end in CRLF";
            }
            ReadOnlySpan<byte> line = buf.AsSpan(r.Start, lf - 1 - r.Start);
            total += line.Length + 2;
            if (total > maxTrailerBytes)
            {
                return "trailers too large";
            }
            if (line.Length != 0 && strictTrailers)
            {
                int colon = line.IndexOf((byte)':');
                if (line[0] == (byte)' ' || line[0] == (byte)'\t' || colon <= 0 || !HttpSyntax.IsToken(line[..colon]) ||
                    !HttpSyntax.IsFieldValue(line[(colon + 1)..].Trim(" \t"u8)))
                {
                    return "invalid trailer field";
                }
            }
            dst.Write(buf, r.Start, lf + 1 - r.Start);
            r.Start = lf + 1;
            if (line.Length == 0)
            {
                return null;
            }
        }
    }
}

/// <summary>One audited decision.</summary>
public readonly record struct HttpAuditRecord(string Action, string Scheme, string Method, string Host, int Port, string Path, string Rule, int Status, string Reason);

/// <summary>Receives audit records.</summary>
public interface IHttpAuditSink
{
    /// <summary>Records one decision. It must not block for long.</summary>
    void Record(in HttpAuditRecord record);
}
