// Port of pkg/tcpip/checksum.
//
// The file lives in Gvx.Base, not Gvx.Tcpip, because pkg/buffer (Gvx.Buffer)
// depends on it and the netstack in Gvx.Tcpip depends on Gvx.Buffer.
//
// Go sums 64-bit words with add-with-carry and byte-swaps the accumulator
// (RFC 1071 section 1.2.B). The port sums 32-bit little-endian halves into
// 64-bit vector lanes, which never overflow for spans below 2 GiB, then folds
// and swaps once. One's-complement sums are byte-order independent and equal
// modulo 0xffff, and both versions fold a nonzero sum to a nonzero value, so
// results match the Go version bit for bit (tests/golden/checksum).

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;

namespace Gvx.Tcpip;

/// <summary>Internet checksum (RFC 1071) helpers (pkg/tcpip/checksum).</summary>
public static class Checksum
{
    /// <summary>Size of a checksum field in bytes.</summary>
    public const int Size = 2;

    /// <summary>Writes xsum to b in network byte order.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Put(Span<byte> b, ushort xsum) => BinaryPrimitives.WriteUInt16BigEndian(b, xsum);

    /// <summary>
    /// Returns the folded (not complemented) one's-complement sum of buf,
    /// starting from initial.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ushort Calculate(ReadOnlySpan<byte> buf, ushort initial) => Calculate(buf, false, initial, out _);

    /// <summary>Returns Combine(a, b): the one's-complement sum of two checksums.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ushort Combine(ushort a, ushort b)
    {
        uint v = (uint)a + b;
        return (ushort)(v + (v >> 16));
    }

    /// <summary>
    /// Port of calculateChecksum. odd reports that an odd number of bytes was
    /// summed before buf, so buf[0] is the low byte of a 16-bit word.
    /// </summary>
    internal static ushort Calculate(ReadOnlySpan<byte> buf, bool odd, ushort initial, out bool oddOut)
    {
        ulong acc = initial;
        if (odd)
        {
            // Go indexes buf[0] here and panics on an empty buf; so does the port.
            acc += buf[0];
            buf = buf[1..];
        }
        oddOut = (buf.Length & 1) != 0;

        int even = buf.Length & ~1;
        if (even != 0)
        {
            // Sum of little-endian words, folded to 16 bits, then swapped to
            // big-endian order.
            acc += BinaryPrimitives.ReverseEndianness(Fold(SumLittleEndian(buf[..even])));
        }
        if (oddOut)
        {
            acc += (ulong)buf[even] << 8;
        }
        return Fold(acc);
    }

    /// <summary>Folds a 64-bit one's-complement accumulator to 16 bits (Go reduce).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ushort Fold(ulong acc)
    {
        acc = (acc >> 32) + (acc & 0xffff_ffff);
        uint acc32 = (uint)((acc >> 32) + acc);
        acc32 = (acc32 >> 16) + (acc32 & 0xffff);
        return (ushort)((acc32 >> 16) + acc32);
    }

    /// <summary>
    /// Sums buf (even length) as little-endian 32-bit words, with a 16-bit
    /// word for a trailing 2-byte remainder. The result is not folded.
    /// </summary>
    /// <remarks>
    /// Bounds: every load at offset i reads w bytes only when i + w &lt;= n,
    /// where n is buf.Length. The unchecked loads skip per-access bounds checks.
    /// </remarks>
    private static ulong SumLittleEndian(ReadOnlySpan<byte> buf)
    {
        ref byte p = ref MemoryMarshal.GetReference(buf);
        nuint n = (nuint)buf.Length;
        nuint i = 0;
        ulong sum = 0;

        if (Vector512.IsHardwareAccelerated && n >= 128)
        {
            var a0 = Vector512<ulong>.Zero;
            var a1 = Vector512<ulong>.Zero;
            var lo = Vector512.Create(0xffff_ffffUL);
            for (; i + 128 <= n; i += 128)
            {
                var v0 = Vector512.LoadUnsafe(ref p, i).AsUInt64();
                var v1 = Vector512.LoadUnsafe(ref p, i + 64).AsUInt64();
                a0 += (v0 & lo) + (v0 >>> 32);
                a1 += (v1 & lo) + (v1 >>> 32);
            }
            sum += Vector512.Sum(a0 + a1);
        }
        if (Vector256.IsHardwareAccelerated && n - i >= 64)
        {
            var a0 = Vector256<ulong>.Zero;
            var a1 = Vector256<ulong>.Zero;
            var lo = Vector256.Create(0xffff_ffffUL);
            for (; i + 64 <= n; i += 64)
            {
                var v0 = Vector256.LoadUnsafe(ref p, i).AsUInt64();
                var v1 = Vector256.LoadUnsafe(ref p, i + 32).AsUInt64();
                a0 += (v0 & lo) + (v0 >>> 32);
                a1 += (v1 & lo) + (v1 >>> 32);
            }
            sum += Vector256.Sum(a0 + a1);
        }
        // Small buffers (headers) stay scalar: a wide load over fresh narrow stores stalls store forwarding.
        if (Vector128.IsHardwareAccelerated && n >= 32 && n - i >= 16)
        {
            var a0 = Vector128<ulong>.Zero;
            var lo = Vector128.Create(0xffff_ffffUL);
            for (; i + 16 <= n; i += 16)
            {
                var v0 = Vector128.LoadUnsafe(ref p, i).AsUInt64();
                a0 += (v0 & lo) + (v0 >>> 32);
            }
            sum += Vector128.Sum(a0);
        }
        for (; i + 4 <= n; i += 4)
        {
            sum += Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref p, i));
        }
        if (i < n)
        {
            sum += Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref p, i));
        }
        return sum;
    }
}

/// <summary>
/// Incremental checksum over a sequence of buffers (checksum.Checksumer).
/// A value type: keep it in a local or a field and pass it by reference.
/// </summary>
public struct Checksumer
{
    private ushort _sum;
    private bool _odd;

    /// <summary>Adds b to the running checksum.</summary>
    public void Add(ReadOnlySpan<byte> b)
    {
        if (b.Length > 0)
        {
            _sum = global::Gvx.Tcpip.Checksum.Calculate(b, _odd, _sum, out _odd);
        }
    }

    /// <summary>Returns the checksum of every byte added so far.</summary>
    public readonly ushort Checksum() => _sum;
}
