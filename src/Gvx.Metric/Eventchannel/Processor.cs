// Port of pkg/eventchannel/processor.go.

using System.Diagnostics;
using System.Globalization;
using System.Text;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Gvx.Errors;
using Gvx.Eventchannel.Proto;

namespace Gvx.Eventchannel;

/// <summary>Prints a stream of DebugEvent messages (Go: eventProcessor).</summary>
public sealed class EventProcessor
{
    private const int MaxVarintLen64 = 10;

    private readonly bool _filtering;

    // Number of events omitted since the last printed event.
    private ulong _filtered;

    // Despite the Go comment, names in this set are skipped, not shown.
    private readonly HashSet<string> _allowlist;

    /// <summary>Clock for the timestamp line; defaults to the host clock.</summary>
    internal Func<string> Now { get; init; } = static () => Gvx.Time.GoTime.Now().GoString();

    public EventProcessor(IEnumerable<string> filters)
    {
        _allowlist = new HashSet<string>(filters, StringComparer.Ordinal);
        _filtering = _allowlist.Count > 0;
    }

    /// <summary>Go: io.ReadFull.</summary>
    private static GoError? ReadFull(Stream src, Span<byte> buf)
    {
        int done = 0;
        while (done < buf.Length)
        {
            int n = src.Read(buf[done..]);
            if (n == 0)
            {
                return done == 0 ? GoError.EOF : GoError.ErrUnexpectedEOF;
            }
            done += n;
        }
        return null;
    }

    /// <summary>Reads and prints one event (Go: eventProcessor.processOne).</summary>
    public GoError? ProcessOne(Stream src, Stream output)
    {
        // Go always reads ten bytes for the length, even when the message is
        // shorter; the excess bytes of a short final frame are lost.
        Span<byte> lenbuf = stackalloc byte[MaxVarintLen64];
        if (ReadFull(src, lenbuf) is { } err)
        {
            return err;
        }
        if (!TryUvarint(lenbuf, out ulong msglen, out int consumed))
        {
            return new GoError("couldn't parse the message length");
        }
        var buf = new byte[msglen];
        int extra = Math.Min(buf.Length, MaxVarintLen64 - consumed);
        lenbuf.Slice(consumed, extra).CopyTo(buf);
        if (ReadFull(src, buf.AsSpan(extra)) is { } err2)
        {
            return err2;
        }

        Any encoded;
        try
        {
            encoded = Any.Parser.ParseFrom(buf);
        }
        catch (InvalidProtocolBufferException e)
        {
            return new GoError($"failed to unmarshal 'any' protobuf message: {e.Message}");
        }
        DebugEvent ev;
        try
        {
            ev = encoded.Unpack<DebugEvent>();
        }
        catch (InvalidProtocolBufferException e)
        {
            return new GoError($"failed to decode 'any' protobuf message: {e.Message}");
        }

        if (_filtering && _allowlist.Contains(ev.Name))
        {
            _filtered++;
            return null;
        }
        var sb = new StringBuilder();
        if (_filtering && _filtered > 0)
        {
            sb.Append(CultureInfo.InvariantCulture, $"... filtered {_filtered} {(_filtered == 1 ? "event" : "events")} ...\n\n");
            _filtered = 0;
        }
        sb.Append(Now()).Append('\n').Append(ev.Name).Append(" {\n").Append(ev.Text).Append("}\n\n");
        output.Write(Encoding.UTF8.GetBytes(sb.ToString()));
        return null;
    }

    /// <summary>Go: binary.Uvarint, reporting failure for consumed &lt;= 0.</summary>
    private static bool TryUvarint(ReadOnlySpan<byte> b, out ulong v, out int consumed)
    {
        v = 0;
        int shift = 0;
        for (int i = 0; i < b.Length; i++)
        {
            if (i == MaxVarintLen64)
            {
                break;
            }
            byte c = b[i];
            if (c < 0x80)
            {
                if (i == MaxVarintLen64 - 1 && c > 1)
                {
                    break;
                }
                v |= (ulong)c << shift;
                consumed = i + 1;
                return true;
            }
            v |= (ulong)(c & 0x7f) << shift;
            shift += 7;
        }
        v = 0;
        consumed = 0;
        return false;
    }

    /// <summary>
    /// Prints every event in src until end of stream (Go: ProcessAll).
    /// Returns null at a clean end of stream.
    /// </summary>
    public static GoError? ProcessAll(Stream src, IEnumerable<string> filters, Stream output) =>
        new EventProcessor(filters).Run(src, output);

    internal GoError? Run(Stream src, Stream output)
    {
        while (true)
        {
            var err = ProcessOne(src, output);
            if (err is null)
            {
                continue;
            }
            return ReferenceEquals(err, GoError.EOF) ? null : err;
        }
    }
}

