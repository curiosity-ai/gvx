// Port of the SockAddr and SockErrCMsg interfaces of pkg/abi/linux/socket.go
// and errqueue.go. The fixed-layout structs are generated; these partial
// declarations make them usable through the Go interfaces.

using System.Runtime.InteropServices;
using Gvx.Marshalling;

namespace Gvx.Abi;

/// <summary>A socket address (Go: linux.SockAddr).</summary>
public interface ISockAddr : IMarshallable
{
}

/// <summary>A socket error control message (Go: linux.SockErrCMsg).</summary>
public interface ISockErrCMsg : IMarshallable
{
    /// <summary>The control message level.</summary>
    uint Level();

    /// <summary>The control message type.</summary>
    uint Type();
}

/// <summary>Marshalling for fixed-size ABI structs used as interfaces.</summary>
internal static class FixedMarshal
{
    public static Span<byte> Marshal<T>(scoped in T v, Span<byte> dst) where T : unmanaged
    {
        MemoryMarshal.Write(dst, in v);
        return dst[Marshaller.SizeBytes<T>()..];
    }

    public static ReadOnlySpan<byte> Unmarshal<T>(out T v, ReadOnlySpan<byte> src) where T : unmanaged
    {
        v = MemoryMarshal.Read<T>(src);
        return src[Marshaller.SizeBytes<T>()..];
    }
}

public partial struct SockAddrInet : ISockAddr
{
    /// <inheritdoc/>
    public readonly int SizeBytes() => 16;

    /// <inheritdoc/>
    public readonly Span<byte> MarshalBytes(Span<byte> dst) => FixedMarshal.Marshal(this, dst);

    /// <inheritdoc/>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src) => FixedMarshal.Unmarshal(out this, src);
}

public partial struct SockAddrInet6 : ISockAddr
{
    /// <inheritdoc/>
    public readonly int SizeBytes() => 28;

    /// <inheritdoc/>
    public readonly Span<byte> MarshalBytes(Span<byte> dst) => FixedMarshal.Marshal(this, dst);

    /// <inheritdoc/>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src) => FixedMarshal.Unmarshal(out this, src);
}

public partial struct SockAddrLink : ISockAddr
{
    /// <inheritdoc/>
    public readonly int SizeBytes() => 20;

    /// <inheritdoc/>
    public readonly Span<byte> MarshalBytes(Span<byte> dst) => FixedMarshal.Marshal(this, dst);

    /// <inheritdoc/>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src) => FixedMarshal.Unmarshal(out this, src);
}

public partial struct SockAddrNetlink : ISockAddr
{
    /// <inheritdoc/>
    public readonly int SizeBytes() => 12;

    /// <inheritdoc/>
    public readonly Span<byte> MarshalBytes(Span<byte> dst) => FixedMarshal.Marshal(this, dst);

    /// <inheritdoc/>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src) => FixedMarshal.Unmarshal(out this, src);
}

public partial struct SockAddrUnix : ISockAddr
{
    /// <inheritdoc/>
    public readonly int SizeBytes() => 110;

    /// <inheritdoc/>
    public readonly Span<byte> MarshalBytes(Span<byte> dst) => FixedMarshal.Marshal(this, dst);

    /// <inheritdoc/>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src) => FixedMarshal.Unmarshal(out this, src);
}

public partial struct SockErrCMsgIPv4 : ISockErrCMsg
{
    /// <inheritdoc/>
    public readonly int SizeBytes() => 32;

    /// <inheritdoc/>
    public readonly Span<byte> MarshalBytes(Span<byte> dst) => FixedMarshal.Marshal(this, dst);

    /// <inheritdoc/>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src) => FixedMarshal.Unmarshal(out this, src);

    readonly uint ISockErrCMsg.Level() => Linux.SOL_IP;

    readonly uint ISockErrCMsg.Type() => Linux.IP_RECVERR;
}

public partial struct SockErrCMsgIPv6 : ISockErrCMsg
{
    /// <inheritdoc/>
    public readonly int SizeBytes() => 44;

    /// <inheritdoc/>
    public readonly Span<byte> MarshalBytes(Span<byte> dst) => FixedMarshal.Marshal(this, dst);

    /// <inheritdoc/>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src) => FixedMarshal.Unmarshal(out this, src);

    readonly uint ISockErrCMsg.Level() => Linux.SOL_IPV6;

    readonly uint ISockErrCMsg.Type() => Linux.IPV6_RECVERR;
}
