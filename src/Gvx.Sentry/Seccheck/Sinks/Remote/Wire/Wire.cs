// Port of pkg/sentry/seccheck/sinks/remote/wire/wire.go and its go_marshal
// methods (wire_abi_autogen_unsafe.go): the header in front of every point
// the remote sink sends.

using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace Gvx.Sentry.Seccheck.Sinks.Remote.Wire;

/// <summary>Constants of the remote wire protocol.</summary>
public static class Wire
{
    /// <summary>The current wire and protocol version.</summary>
    public const uint CurrentVersion = 1;

    /// <summary>The size of the header struct in bytes.</summary>
    public const int HeaderStructSize = 8;
}

/// <summary>
/// Describes the message sent to the remote process. The payload follows
/// the header immediately:
/// HeaderSize (16 bits), MessageType (16 bits), DroppedCount (32 bits).
/// Fields are little-endian, as go_marshal writes them on every supported host.
/// </summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public struct Header
{
    /// <summary>The header size in bytes; lets the header grow compatibly.</summary>
    public ushort HeaderSize;

    /// <summary>One of the points MessageType values; says how to read the payload.</summary>
    public ushort MessageType;

    /// <summary>The number of points dropped so far; wraps around.</summary>
    public uint DroppedCount;

    /// <summary>go_marshal SizeBytes.</summary>
    public static int SizeBytes() => Wire.HeaderStructSize;

    /// <summary>go_marshal MarshalBytes: writes the header and returns the rest of dst.</summary>
    public readonly Span<byte> MarshalBytes(Span<byte> dst)
    {
        BinaryPrimitives.WriteUInt16LittleEndian(dst, HeaderSize);
        BinaryPrimitives.WriteUInt16LittleEndian(dst[2..], MessageType);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[4..], DroppedCount);
        return dst[Wire.HeaderStructSize..];
    }

    /// <summary>go_marshal UnmarshalBytes: reads the header and returns the rest of src.</summary>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        HeaderSize = BinaryPrimitives.ReadUInt16LittleEndian(src);
        MessageType = BinaryPrimitives.ReadUInt16LittleEndian(src[2..]);
        DroppedCount = BinaryPrimitives.ReadUInt32LittleEndian(src[4..]);
        return src[Wire.HeaderStructSize..];
    }

    /// <summary>go_marshal MarshalUnsafe: same bytes as MarshalBytes.</summary>
    public readonly Span<byte> MarshalUnsafe(Span<byte> dst) => MarshalBytes(dst);

    /// <summary>go_marshal UnmarshalUnsafe: same as UnmarshalBytes.</summary>
    public ReadOnlySpan<byte> UnmarshalUnsafe(ReadOnlySpan<byte> src) => UnmarshalBytes(src);
}
