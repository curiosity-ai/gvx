// Port of pkg/log/log.go (Writer, MultiEmitter, TestEmitter), glog.go,
// json.go, and json_k8s.go.

using System.Buffers;
using System.Buffers.Text;
using System.Text;

namespace Gvx;

/// <summary>
/// Writes log messages (Go: log.Emitter). The port passes the caller's file
/// and line, from <c>CallerFilePath</c>, instead of a stack depth. A null file
/// means the caller is unknown.
/// </summary>
public interface IEmitter
{
    void Emit(LogLevel level, DateTimeOffset timestamp, string message, string? file, int line);
}

/// <summary>
/// Writes whole lines to a stream and counts failed writes (Go: log.Writer).
/// After a failure, the next successful write reports how many messages were
/// dropped.
/// </summary>
public sealed class LogWriter(Stream next) : IEmitter
{
    private readonly Lock _mu = new();
    private int _errors;

    public Stream Next { get; } = next;

    /// <summary>
    /// Writes data and a newline if it lacks one. Returns the bytes of data
    /// written; failed is true when the stream threw.
    /// </summary>
    public int Write(ReadOnlySpan<byte> data, out bool failed)
    {
        failed = false;
        int n = 0;
        if (!data.IsEmpty)
        {
            try
            {
                Next.Write(data);
                n = data.Length;
            }
            catch (IOException)
            {
                lock (_mu)
                {
                    Interlocked.Increment(ref _errors);
                }
                failed = true;
                return n;
            }
        }

        if (data.IsEmpty || data[^1] != (byte)'\n')
        {
            Write("\n"u8, out _);
        }

        if (Volatile.Read(ref _errors) > 0)
        {
            lock (_mu)
            {
                int e = Volatile.Read(ref _errors);
                if (e > 0)
                {
                    Span<byte> msg = stackalloc byte[64];
                    "\n*** Dropped "u8.CopyTo(msg);
                    int len = 13;
                    Utf8Formatter.TryFormat(e, msg[len..], out int w);
                    len += w;
                    " log messages ***\n"u8.CopyTo(msg[len..]);
                    len += 18;
                    try
                    {
                        // Go does not count a failed notice as a dropped message.
                        Next.Write(msg[..len]);
                        Volatile.Write(ref _errors, 0);
                    }
                    catch (IOException)
                    {
                    }
                }
            }
        }
        return n;
    }

    /// <summary>Writes the message alone (Go: Writer.Emit).</summary>
    public void Emit(LogLevel level, DateTimeOffset timestamp, string message, string? file, int line)
    {
        LogFormat.WithUtf8(message, this, static (bytes, w) => w.Write(bytes, out _));
    }
}

/// <summary>Sends each message to every emitter (Go: log.MultiEmitter).</summary>
public sealed class MultiEmitter(params IEmitter[] emitters) : IEmitter
{
    public IEmitter[] Emitters { get; } = emitters;

    public void Emit(LogLevel level, DateTimeOffset timestamp, string message, string? file, int line)
    {
        foreach (var e in Emitters)
        {
            e.Emit(level, timestamp, message, file, line);
        }
    }
}

/// <summary>Forwards messages to a test log (Go: log.TestEmitter).</summary>
public sealed class TestEmitter(Action<string> logf) : IEmitter
{
    public void Emit(LogLevel level, DateTimeOffset timestamp, string message, string? file, int line) => logf(message);
}

/// <summary>glog-style lines (Go: log.GoogleEmitter).</summary>
public sealed class GoogleEmitter(LogWriter writer) : IEmitter
{
    private static readonly int s_pid = Environment.ProcessId;

    public LogWriter Writer { get; } = writer;

    public void Emit(LogLevel level, DateTimeOffset timestamp, string message, string? file, int line) =>
        Emit(level, timestamp, message, file, line, s_pid);

    /// <summary>Emits with an explicit process id, for tests.</summary>
    public void Emit(LogLevel level, DateTimeOffset timestamp, string message, string? file, int line, int pid)
    {
        var buf = LogFormat.Scratch();
        LogFormat.Google(buf, level, timestamp, message, file, line, pid);
        Writer.Write(buf.WrittenSpan, out _);
    }
}

/// <summary>JSON lines with a "msg" field (Go: log.JSONEmitter).</summary>
public sealed class JsonEmitter(LogWriter writer) : IEmitter
{
    public LogWriter Writer { get; } = writer;

    public void Emit(LogLevel level, DateTimeOffset timestamp, string message, string? file, int line)
    {
        var buf = LogFormat.Scratch();
        LogFormat.Json(buf, "{\"msg\":"u8, level, timestamp, message, file, line);
        Writer.Write(buf.WrittenSpan, out _);
    }
}

/// <summary>Kubernetes JSON lines with a "log" field (Go: log.K8sJSONEmitter).</summary>
public sealed class K8sJsonEmitter(LogWriter writer) : IEmitter
{
    public LogWriter Writer { get; } = writer;

    public void Emit(LogLevel level, DateTimeOffset timestamp, string message, string? file, int line)
    {
        var buf = LogFormat.Scratch();
        LogFormat.Json(buf, "{\"log\":"u8, level, timestamp, message, file, line);
        Writer.Write(buf.WrittenSpan, out _);
    }
}

/// <summary>Byte-exact formatting shared by the emitters.</summary>
public static class LogFormat
{
    private const string Hex = "0123456789abcdef";

    [ThreadStatic]
    private static ArrayBufferWriter<byte>? t_scratch;

    /// <summary>Returns this thread's empty line buffer. Emitters never nest, so one buffer suffices.</summary>
    internal static ArrayBufferWriter<byte> Scratch()
    {
        var b = t_scratch ??= new ArrayBufferWriter<byte>(256);
        if (b.Capacity > 1 << 16)
        {
            // Drop buffers grown by huge messages.
            t_scratch = b = new ArrayBufferWriter<byte>(256);
        }
        b.ResetWrittenCount();
        return b;
    }

    internal static void WithUtf8<TState>(string s, TState state, Action<ReadOnlySpan<byte>, TState> body)
    {
        int max = Encoding.UTF8.GetMaxByteCount(s.Length);
        byte[]? rented = null;
        Span<byte> buf = max <= 512 ? stackalloc byte[512] : (rented = ArrayPool<byte>.Shared.Rent(max));
        try
        {
            int n = Encoding.UTF8.GetBytes(s, buf);
            body(buf[..n], state);
        }
        finally
        {
            if (rented != null)
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    /// <summary>Strips the directory, as Go does with the last '/'.</summary>
    public static ReadOnlySpan<char> BaseName(string file)
    {
        int slash = file.AsSpan().LastIndexOfAny('/', '\\');
        return slash >= 0 ? file.AsSpan(slash + 1) : file;
    }

    /// <summary>
    /// Writes "%c%02d%02d %02d:%02d:%02d.%06d % 7d %s:%d] %s\n" as
    /// GoogleEmitter does.
    /// </summary>
    public static void Google(IBufferWriter<byte> w, LogLevel level, DateTimeOffset ts, string message, string? file, int line, int pid)
    {
        char prefix = level switch
        {
            LogLevel.Debug => 'D',
            LogLevel.Info => 'I',
            LogLevel.Warning => 'W',
            _ => '?',
        };
        Span<byte> head = stackalloc byte[64];
        int i = 0;
        head[i++] = (byte)prefix;
        Two(head, ref i, ts.Month);
        Two(head, ref i, ts.Day);
        head[i++] = (byte)' ';
        Two(head, ref i, ts.Hour);
        head[i++] = (byte)':';
        Two(head, ref i, ts.Minute);
        head[i++] = (byte)':';
        Two(head, ref i, ts.Second);
        head[i++] = (byte)'.';
        int micro = (int)(ts.Ticks % TimeSpan.TicksPerSecond / 10);
        Utf8Formatter.TryFormat(micro, head[i..], out int n, new StandardFormat('D', 6));
        i += n;
        head[i++] = (byte)' ';
        // "% 7d": a sign column (space when positive), right-aligned in 7.
        Span<byte> num = stackalloc byte[16];
        int nl = 0;
        num[nl++] = pid < 0 ? (byte)'-' : (byte)' ';
        Utf8Formatter.TryFormat(Math.Abs((long)pid), num[nl..], out n);
        nl += n;
        for (int pad = 7 - nl; pad > 0; pad--)
        {
            head[i++] = (byte)' ';
        }
        num[..nl].CopyTo(head[i..]);
        i += nl;
        head[i++] = (byte)' ';
        w.Write(head[..i]);
        WriteUtf8(w, file is null ? "???" : BaseName(file));
        i = 0;
        head[i++] = (byte)':';
        Utf8Formatter.TryFormat(file is null ? 0 : line, head[i..], out n);
        i += n;
        head[i++] = (byte)']';
        head[i++] = (byte)' ';
        w.Write(head[..i]);
        WriteUtf8(w, message);
        w.Write("\n"u8);
    }

    private static void Two(Span<byte> b, ref int i, int v)
    {
        b[i++] = (byte)('0' + v / 10);
        b[i++] = (byte)('0' + v % 10);
    }

    private static void WriteUtf8(IBufferWriter<byte> w, ReadOnlySpan<char> s)
    {
        var span = w.GetSpan(Encoding.UTF8.GetMaxByteCount(s.Length));
        w.Advance(Encoding.UTF8.GetBytes(s, span));
    }

    /// <summary>Writes Go's json.Marshal of the emitter struct, without a newline.</summary>
    public static void Json(IBufferWriter<byte> w, ReadOnlySpan<byte> open, LogLevel level, DateTimeOffset ts, string message, string? file, int line)
    {
        string levelJson = LevelJson(level);
        w.Write(open);
        w.Write("\""u8);
        if (file != null)
        {
            JsonEscape(w, BaseName(file));
            Span<byte> tmp = stackalloc byte[16];
            tmp[0] = (byte)':';
            Utf8Formatter.TryFormat(line, tmp[1..], out int n);
            tmp[n + 1] = (byte)']';
            tmp[n + 2] = (byte)' ';
            w.Write(tmp[..(n + 3)]);
        }
        JsonEscape(w, message);
        w.Write("\",\"level\":"u8);
        WriteUtf8(w, levelJson);
        w.Write(",\"time\":\""u8);
        Rfc3339Nano(w, ts);
        w.Write("\"}"u8);
    }

    /// <summary>Go: Level.MarshalJSON. Throws for unknown levels, which makes Go's emitters panic.</summary>
    public static string LevelJson(LogLevel l) => l switch
    {
        LogLevel.Warning => "\"warning\"",
        LogLevel.Info => "\"info\"",
        LogLevel.Debug => "\"debug\"",
        _ => throw new FormatException($"unknown level {Log.LevelString(l)}"),
    };

    /// <summary>Go: Level.UnmarshalJSON. Throws with Go's message for unknown input.</summary>
    public static LogLevel ParseLevelJson(ReadOnlySpan<byte> b)
    {
        if (b.SequenceEqual("0"u8) || b.SequenceEqual("\"warning\""u8))
        {
            return LogLevel.Warning;
        }
        if (b.SequenceEqual("1"u8) || b.SequenceEqual("\"info\""u8))
        {
            return LogLevel.Info;
        }
        if (b.SequenceEqual("2"u8) || b.SequenceEqual("\"debug\""u8))
        {
            return LogLevel.Debug;
        }
        throw new FormatException($"unknown level {GoQuote(b)}");
    }

    private static string GoQuote(ReadOnlySpan<byte> b)
    {
        var sb = new StringBuilder("\"");
        foreach (byte c in b)
        {
            switch (c)
            {
                case (byte)'"': sb.Append("\\\""); break;
                case (byte)'\\': sb.Append("\\\\"); break;
                case (byte)'\n': sb.Append("\\n"); break;
                case (byte)'\t': sb.Append("\\t"); break;
                case (byte)'\r': sb.Append("\\r"); break;
                default:
                    if (c < 0x20 || c >= 0x7f)
                    {
                        sb.Append("\\x").Append(Hex[c >> 4]).Append(Hex[c & 0xF]);
                    }
                    else
                    {
                        sb.Append((char)c);
                    }
                    break;
            }
        }
        return sb.Append('"').ToString();
    }

    /// <summary>
    /// Escapes s as Go's encoding/json does with HTML escaping on: '&lt;',
    /// '&gt;', '&amp;', U+2028, and U+2029 become \u escapes and invalid UTF-16
    /// becomes �.
    /// </summary>
    public static void JsonEscape(IBufferWriter<byte> w, ReadOnlySpan<char> s)
    {
        Span<byte> esc = stackalloc byte[6];
        while (!s.IsEmpty)
        {
            var status = Rune.DecodeFromUtf16(s, out Rune r, out int used);
            s = s[used..];
            if (status != OperationStatus.Done)
            {
                w.Write("\\ufffd"u8);
                continue;
            }
            int v = r.Value;
            if (v < 0x80)
            {
                byte c = (byte)v;
                if (c >= 0x20 && c != '"' && c != '\\' && c != '<' && c != '>' && c != '&')
                {
                    w.Write([c]);
                    continue;
                }
                switch (c)
                {
                    case (byte)'\\': w.Write("\\\\"u8); continue;
                    case (byte)'"': w.Write("\\\""u8); continue;
                    case (byte)'\b': w.Write("\\b"u8); continue;
                    case (byte)'\f': w.Write("\\f"u8); continue;
                    case (byte)'\n': w.Write("\\n"u8); continue;
                    case (byte)'\r': w.Write("\\r"u8); continue;
                    case (byte)'\t': w.Write("\\t"u8); continue;
                }
                "\\u00"u8.CopyTo(esc);
                esc[4] = (byte)Hex[c >> 4];
                esc[5] = (byte)Hex[c & 0xF];
                w.Write(esc);
                continue;
            }
            if (v == 0x2028 || v == 0x2029)
            {
                w.Write(v == 0x2028 ? "\\u2028"u8 : "\\u2029"u8);
                continue;
            }
            var span = w.GetSpan(4);
            w.Advance(r.EncodeToUtf8(span));
        }
    }

    /// <summary>Writes Go's time.RFC3339Nano form: fraction without trailing zeros, "Z" for a zero offset.</summary>
    public static void Rfc3339Nano(IBufferWriter<byte> w, DateTimeOffset ts)
    {
        Span<byte> b = stackalloc byte[40];
        int i = 0;
        Utf8Formatter.TryFormat(ts.Year, b, out int n, new StandardFormat('D', 4));
        i += n;
        b[i++] = (byte)'-';
        Two(b, ref i, ts.Month);
        b[i++] = (byte)'-';
        Two(b, ref i, ts.Day);
        b[i++] = (byte)'T';
        Two(b, ref i, ts.Hour);
        b[i++] = (byte)':';
        Two(b, ref i, ts.Minute);
        b[i++] = (byte)':';
        Two(b, ref i, ts.Second);
        long ns = ts.Ticks % TimeSpan.TicksPerSecond * 100;
        if (ns != 0)
        {
            b[i++] = (byte)'.';
            Utf8Formatter.TryFormat(ns, b[i..], out n, new StandardFormat('D', 9));
            while (b[i + n - 1] == (byte)'0')
            {
                n--;
            }
            i += n;
        }
        int off = (int)ts.Offset.TotalMinutes;
        if (off == 0)
        {
            b[i++] = (byte)'Z';
        }
        else
        {
            b[i++] = off < 0 ? (byte)'-' : (byte)'+';
            off = Math.Abs(off);
            Two(b, ref i, off / 60);
            b[i++] = (byte)':';
            Two(b, ref i, off % 60);
        }
        w.Write(b[..i]);
    }
}
