// The state model of Go's time.Time, which pkg/state registers as a binary
// type (registerBinary in pkg/state/types.go): the wire engine saves a struct
// named time.Time with one field, value, that holds MarshalBinary's bytes,
// and the graph engine saves the same bytes. stateify-cs maps time.Time
// fields here.

using Gvx.State;

[assembly: GoPackage("time", "time")]

namespace Gvx.Sentry.StateModel.Time;

/// <summary>The saved form of a Go time.Time: its MarshalBinary bytes.</summary>
[Savable("time.Time")]
public partial struct Time
{
    public ByteString value;

    /// <summary>
    /// The MarshalBinary form of a time in UTC (Go: time.Time.MarshalBinary
    /// of a UTC time, version 1): seconds since January 1, year 1, then
    /// nanoseconds, then the zone offset -1 that marks UTC.
    /// </summary>
    public static Time FromUnixNano(long sec, int nsec)
    {
        // Go's absolute seconds count from year 1.
        const long unixToInternal = (1969 * 365 + 1969 / 4 - 1969 / 100 + 1969 / 400) * 86400L;
        long s = sec + unixToInternal;
        var b = new byte[15];
        b[0] = 1;
        System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(b.AsSpan(1), s);
        System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(b.AsSpan(9), nsec);
        b[13] = 0xff;
        b[14] = 0xff;
        return new Time { value = new ByteString(b) };
    }

    /// <summary>The MarshalBinary form of a .NET time in UTC.</summary>
    public static Time FromDateTime(DateTime t)
    {
        if (t == default)
        {
            // Go's zero time.Time: year 1, UTC.
            return FromUnixNano(-((1969 * 365 + 1969 / 4 - 1969 / 100 + 1969 / 400) * 86400L), 0);
        }
        long ticks = t.ToUniversalTime().Ticks - DateTime.UnixEpoch.Ticks;
        long sec = Math.DivRem(ticks, TimeSpan.TicksPerSecond, out long rem);
        if (rem < 0)
        {
            sec--;
            rem += TimeSpan.TicksPerSecond;
        }
        return FromUnixNano(sec, (int)(rem * 100));
    }

    /// <summary>The .NET UTC time of a MarshalBinary form (Go: UnmarshalBinary, without zones).</summary>
    public readonly DateTime ToDateTime()
    {
        ReadOnlySpan<byte> b = value.Span;
        if (b.Length < 15 || (b[0] != 1 && b[0] != 2))
        {
            throw new StateException("time.Time: invalid binary form");
        }
        long s = System.Buffers.Binary.BinaryPrimitives.ReadInt64BigEndian(b[1..]);
        int ns = System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(b[9..]);
        const long unixToInternal = (1969 * 365 + 1969 / 4 - 1969 / 100 + 1969 / 400) * 86400L;
        if (s == 0 && ns == 0)
        {
            return default;
        }
        return DateTime.UnixEpoch.AddTicks(((s - unixToInternal) * TimeSpan.TicksPerSecond) + (ns / 100));
    }
}
