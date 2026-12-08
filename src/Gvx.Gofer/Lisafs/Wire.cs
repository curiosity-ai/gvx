// Encoding helpers and message interfaces for pkg/lisafs (message.go and the
// go_marshal methods in lisafs_abi_autogen_unsafe.go).

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Gvx.Lisafs;

/// <summary>
/// A lisafs message: its encoded size, its encoding, and a decoder that
/// rejects short input (Go: the marshalFunc and unmarshalFunc pairs).
/// </summary>
public interface IMessage
{
    /// <summary>The encoded size in bytes.</summary>
    int SizeBytes();

    /// <summary>
    /// Encodes into dst and returns how far it advanced. Bytes that Go skips
    /// (padding) are left unchanged.
    /// </summary>
    int MarshalBytes(Span<byte> dst);

    /// <summary>Decodes from src; on failure returns false and leaves consumed at 0.</summary>
    bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed);
}

/// <summary>A fixed-layout message with go_marshal's whole-struct copy methods.</summary>
public interface IFixedMessage : IMessage
{
    /// <summary>Copies the whole struct, padding included.</summary>
    int MarshalUnsafe(Span<byte> dst);

    /// <summary>Copies the whole struct from src, padding included.</summary>
    int UnmarshalUnsafe(ReadOnlySpan<byte> src);
}

/// <summary>Struct copies for the fixed-layout messages (little-endian hosts).</summary>
internal static class Wire
{
    private static class SizeOf<T>
        where T : unmanaged
    {
        public static readonly int Value = Marshal.SizeOf<T>();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int Put<T>(in T v, Span<byte> dst)
        where T : unmanaged
    {
        MemoryMarshal.Write(dst, in v);
        return SizeOf<T>.Value;
    }

    /// <summary>Writes v but keeps the destination bytes of up to two padding ranges.</summary>
    public static int PutSkipping<T>(in T v, Span<byte> dst, int off1, int len1, int off2 = 0, int len2 = 0)
        where T : unmanaged
    {
        int size = SizeOf<T>.Value;
        Span<byte> saved = stackalloc byte[8];
        dst.Slice(off1, len1).CopyTo(saved);
        if (len2 != 0)
        {
            dst.Slice(off2, len2).CopyTo(saved[4..]);
        }
        MemoryMarshal.Write(dst, in v);
        saved[..len1].CopyTo(dst.Slice(off1, len1));
        if (len2 != 0)
        {
            saved.Slice(4, len2).CopyTo(dst.Slice(off2, len2));
        }
        return size;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int Get<T>(out T v, ReadOnlySpan<byte> src)
        where T : unmanaged
    {
        v = MemoryMarshal.Read<T>(src);
        return SizeOf<T>.Value;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool Checked<T>(out T v, ReadOnlySpan<byte> src, out int consumed)
        where T : unmanaged
    {
        int size = SizeOf<T>.Value;
        if (src.Length < size)
        {
            v = default;
            consumed = 0;
            return false;
        }
        v = MemoryMarshal.Read<T>(src);
        consumed = size;
        return true;
    }

    public static void PutU16(Span<byte> dst, int v) => System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(dst, (ushort)v);

    public static void PutU32(Span<byte> dst, uint v) => System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(dst, v);

    public static void PutU64(Span<byte> dst, ulong v) => System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(dst, v);

    public static ushort U16(ReadOnlySpan<byte> src) => System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(src);

    public static uint U32(ReadOnlySpan<byte> src) => System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(src);

    public static ulong U64(ReadOnlySpan<byte> src) => System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(src);
}
