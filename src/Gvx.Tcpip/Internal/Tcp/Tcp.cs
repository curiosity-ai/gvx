// Port of pkg/tcpip/internal/tcp/tcp.go.

using Gvx.Time;

namespace Gvx.Tcpip.Internal.Tcp;

/// <summary>An offset applied to TCP timestamp values (tcp.TSOffset).</summary>
public readonly record struct TSOffset
{
    private readonly uint _milliseconds;

    private TSOffset(uint milliseconds) => _milliseconds = milliseconds;

    /// <summary>The offset in milliseconds.</summary>
    internal uint Milliseconds => _milliseconds;

    /// <summary>Creates an offset of the given milliseconds (NewTSOffset).</summary>
    public static TSOffset NewTSOffset(uint milliseconds) => new(milliseconds);

    /// <summary>The TCP timestamp for now: milliseconds since the zero time plus the offset, mod 2^32.</summary>
    public uint TSVal(MonotonicTime now) => (uint)now.Sub(default).Milliseconds() + _milliseconds;

    /// <summary>The time since tsEcr was sent, computed in wrapping 32-bit milliseconds.</summary>
    public Duration Elapsed(MonotonicTime now, uint tsEcr) => new((long)(TSVal(now) - tsEcr) * Duration.MillisecondNs);
}
