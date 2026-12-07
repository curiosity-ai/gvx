using System.Globalization;
using System.Text;
using Gvx.Cpuid;

namespace Gvx.Tests;

/// <summary>Parsing and formatting helpers shared by the pkg/cpuid golden replays.</summary>
internal static class CpuidGolden
{
    /// <summary>Splits a golden line on spaces, keeping Go-quoted fields whole.</summary>
    public static List<string> Fields(string line)
    {
        var f = new List<string>();
        int i = 0;
        while (i < line.Length)
        {
            int start = i;
            if (line[i] == '"')
            {
                i++;
                while (line[i] != '"')
                {
                    i += line[i] == '\\' ? 2 : 1;
                }
                i++;
            }
            else
            {
                while (i < line.Length && line[i] != ' ')
                {
                    i++;
                }
            }
            f.Add(line[start..i]);
            i++; // Skip the separator.
        }
        if (line.EndsWith(' '))
        {
            f.Add("");
        }
        return f;
    }

    /// <summary>Inverse of Go's %q for the escapes that the golden files use.</summary>
    public static string Unquote(string q)
    {
        Assert.True(q.Length >= 2 && q[0] == '"' && q[^1] == '"', q);
        var b = new List<byte>();
        for (int i = 1; i < q.Length - 1; i++)
        {
            char c = q[i];
            if (c != '\\')
            {
                b.AddRange(Encoding.UTF8.GetBytes(c.ToString()));
                continue;
            }
            c = q[++i];
            switch (c)
            {
                case 'a': b.Add(7); break;
                case 'b': b.Add(8); break;
                case 'f': b.Add(12); break;
                case 'n': b.Add(10); break;
                case 'r': b.Add(13); break;
                case 't': b.Add(9); break;
                case 'v': b.Add(11); break;
                case '\\': b.Add((byte)'\\'); break;
                case '"': b.Add((byte)'"'); break;
                case 'x':
                    b.Add(byte.Parse(q.AsSpan(i + 1, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                    i += 2;
                    break;
                default:
                    throw new FormatException($"escape \\{c} in {q}");
            }
        }
        return Encoding.UTF8.GetString([.. b]);
    }

    public static string Q(string s) => GoText.Quote(s);

    /// <summary>Go's %q of raw bytes: invalid UTF-8 bytes print as \xNN.</summary>
    public static string QB(ReadOnlySpan<byte> b)
    {
        var sb = new StringBuilder("\"");
        while (!b.IsEmpty)
        {
            if (Rune.DecodeFromUtf8(b, out Rune r, out int n) != System.Buffers.OperationStatus.Done)
            {
                sb.Append("\\x").Append(b[0].ToString("x2", CultureInfo.InvariantCulture));
                n = 1;
            }
            else
            {
                sb.Append(GoText.Quote(r.ToString())[1..^1]);
            }
            b = b[n..];
        }
        return sb.Append('"').ToString();
    }

    public static string T(bool b) => b ? "true" : "false";

    public static string X(ulong v) => v.ToString("x", CultureInfo.InvariantCulture);

    public static ulong PX(string s) => ulong.Parse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    public static uint PX32(string s) => uint.Parse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    public static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    public static string Bits(double d) => X(BitConverter.DoubleToUInt64Bits(d));

    public static double FromBits(string s) => BitConverter.UInt64BitsToDouble(PX(s));

    /// <summary>Go's errString helper of the emitters.</summary>
    public static string Err(Exception? e) => e is null ? "ok" : "err " + e.Message;

    public static string Err(string? e) => e is null ? "ok" : "err " + e;

    /// <summary>Go's %v of a []uint32.</summary>
    public static string GoSlice(uint[]? v) => "[" + (v is null ? "" : string.Join(' ', v)) + "]";

    /// <summary>Replays "log" lines against the messages that the port logged.</summary>
    public sealed class LogCapture : IDisposable
    {
        private readonly IEmitter _oldEmitter = Log.Current.Emitter;
        private readonly LogLevel _oldLevel = Log.Level;
        private readonly int _thread = Environment.CurrentManagedThreadId;
        private readonly Queue<string> _msgs = new();

        public LogCapture()
        {
            Log.SetTarget(new Capture(this));
            Log.Level = LogLevel.Debug;
        }

        private sealed class Capture(LogCapture owner) : IEmitter
        {
            public void Emit(LogLevel level, DateTimeOffset timestamp, string message, string? file, int line)
            {
                if (Environment.CurrentManagedThreadId == owner._thread)
                {
                    lock (owner._msgs)
                    {
                        owner._msgs.Enqueue($"{level} {message}");
                    }
                }
            }
        }

        public string? Next()
        {
            lock (_msgs)
            {
                return _msgs.TryDequeue(out string? m) ? m : null;
            }
        }

        public int Pending
        {
            get
            {
                lock (_msgs)
                {
                    return _msgs.Count;
                }
            }
        }

        public void Clear()
        {
            lock (_msgs)
            {
                _msgs.Clear();
            }
        }

        public void Dispose()
        {
            Log.SetTarget(_oldEmitter);
            Log.Level = _oldLevel;
        }
    }
}

/// <summary>Tests that replace the global log sink run alone.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class CpuidLogCollection
{
    public const string Name = "cpuid log";
}
