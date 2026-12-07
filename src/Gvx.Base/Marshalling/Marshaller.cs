// Port of pkg/marshal and pkg/marshal/primitive.
//
// go_marshal generates SizeBytes, MarshalBytes, UnmarshalBytes, CopyIn, and
// CopyOut for each ABI struct. In C#, Gvx.Abi structs are blittable with the
// exact go_marshal layout (tests/golden/abi), so one set of generic methods
// over T : unmanaged replaces all generated code. Copies go straight between
// guest memory and the struct's own bytes, as packed go_marshal types do.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Errors;

namespace Gvx.Marshalling;

/// <summary>Guest memory access for copy-in and copy-out (marshal.CopyContext).</summary>
public interface ICopyContext
{
    /// <summary>Returns a scratch buffer of at least size bytes, valid until the next call.</summary>
    Span<byte> CopyScratchBuffer(int size);

    /// <summary>Copies src to guest address addr. n is the count copied even on error.</summary>
    Errno CopyOutBytes(Addr addr, ReadOnlySpan<byte> src, out int n);

    /// <summary>Copies guest bytes at addr into dst. n is the count copied even on error.</summary>
    Errno CopyInBytes(Addr addr, Span<byte> dst, out int n);
}

/// <summary>
/// Generic replacement for go_marshal methods. Named Marshaller to avoid
/// clashing with System.Runtime.InteropServices.Marshal.
/// </summary>
public static class Marshaller
{
    /// <summary>Returns the marshalled size of T (SizeBytes).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int SizeBytes<T>() where T : unmanaged => Unsafe.SizeOf<T>();

    /// <summary>Returns the bytes of value without copying.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Span<byte> AsBytes<T>(ref T value) where T : unmanaged =>
        MemoryMarshal.AsBytes(new Span<T>(ref value));

    /// <summary>Writes value to dst and returns the rest of dst (MarshalBytes).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Span<byte> MarshalBytes<T>(in T value, Span<byte> dst) where T : unmanaged
    {
        MemoryMarshal.Write(dst, in value);
        return dst[Unsafe.SizeOf<T>()..];
    }

    /// <summary>Reads value from src and returns the rest of src (UnmarshalBytes).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ReadOnlySpan<byte> UnmarshalBytes<T>(out T value, ReadOnlySpan<byte> src) where T : unmanaged
    {
        value = MemoryMarshal.Read<T>(src);
        return src[Unsafe.SizeOf<T>()..];
    }

    /// <summary>Returns a new array holding value's bytes (marshal.Marshal).</summary>
    public static byte[] Marshal<T>(in T value) where T : unmanaged
    {
        var buf = new byte[Unsafe.SizeOf<T>()];
        MemoryMarshal.Write(buf, in value);
        return buf;
    }

    /// <summary>
    /// Copies T in from addr. On a short copy, value holds the bytes that
    /// arrived and the rest keep their previous contents, as in Go.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Errno CopyIn<T>(this ICopyContext cc, Addr addr, ref T value, out int n) where T : unmanaged =>
        cc.CopyInBytes(addr, AsBytes(ref value), out n);

    /// <summary>Copies T in from addr; value is zero-initialized first.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Errno CopyIn<T>(this ICopyContext cc, Addr addr, out T value) where T : unmanaged
    {
        value = default;
        return cc.CopyInBytes(addr, AsBytes(ref value), out _);
    }

    /// <summary>Copies at most limit bytes of T in from addr (CopyInN).</summary>
    public static Errno CopyInN<T>(this ICopyContext cc, Addr addr, int limit, ref T value, out int n) where T : unmanaged =>
        cc.CopyInBytes(addr, AsBytes(ref value)[..limit], out n);

    /// <summary>Copies value out to addr.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Errno CopyOut<T>(this ICopyContext cc, Addr addr, in T value, out int n) where T : unmanaged =>
        cc.CopyOutBytes(addr, MemoryMarshal.AsBytes(new ReadOnlySpan<T>(in value)), out n);

    /// <summary>Copies value out to addr, discarding the byte count.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Errno CopyOut<T>(this ICopyContext cc, Addr addr, in T value) where T : unmanaged =>
        cc.CopyOutBytes(addr, MemoryMarshal.AsBytes(new ReadOnlySpan<T>(in value)), out _);

    /// <summary>Copies at most limit bytes of value out to addr (CopyOutN).</summary>
    public static Errno CopyOutN<T>(this ICopyContext cc, Addr addr, int limit, in T value, out int n) where T : unmanaged =>
        cc.CopyOutBytes(addr, MemoryMarshal.AsBytes(new ReadOnlySpan<T>(in value))[..limit], out n);

    /// <summary>Copies a contiguous guest array into dst (generated *Slice CopyIn helpers).</summary>
    public static Errno CopyInSpan<T>(this ICopyContext cc, Addr addr, Span<T> dst, out int n) where T : unmanaged =>
        cc.CopyInBytes(addr, MemoryMarshal.AsBytes(dst), out n);

    /// <summary>Copies src out as a contiguous guest array.</summary>
    public static Errno CopyOutSpan<T>(this ICopyContext cc, Addr addr, ReadOnlySpan<T> src, out int n) where T : unmanaged =>
        cc.CopyOutBytes(addr, MemoryMarshal.AsBytes(src), out n);
}
