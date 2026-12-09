// An eight-block ChaCha20 keystream for AVX2, the layout of
// golang.org/x/crypto/chacha20's amd64 assembly: each Vector256 holds one
// state word of eight consecutive blocks, the quarter rounds need no
// shuffles, rotations by 16 and 8 are byte shuffles, and an 8x8 transpose
// turns the words back into blocks.

using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace Gvx.Wireguard.Crypto;

public static partial class ChaChaPoly
{
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<uint> R16(Vector256<uint> v) =>
        Avx2.Shuffle(v.AsByte(), Vector256.Create((byte)2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13)).AsUInt32();

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<uint> R8(Vector256<uint> v) =>
        Avx2.Shuffle(v.AsByte(), Vector256.Create((byte)3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14, 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14)).AsUInt32();

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<uint> R12(Vector256<uint> v) => Avx2.ShiftLeftLogical(v, 12) | Avx2.ShiftRightLogical(v, 20);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<uint> R7(Vector256<uint> v) => Avx2.ShiftLeftLogical(v, 7) | Avx2.ShiftRightLogical(v, 25);

    // Eight blocks (512 bytes) per step. Returns the bytes done.
    private static int Xor512(Span<uint> s, ReadOnlySpan<byte> src, Span<byte> dst)
    {
        int off = 0;
        Vector256<uint> lanes = Vector256.Create(0u, 1, 2, 3, 4, 5, 6, 7);
        while (src.Length - off >= 512)
        {
            Vector256<uint> ctr = Vector256.Create(s[12]) + lanes;
            Vector256<uint> x0 = Vector256.Create(s[0]), x1 = Vector256.Create(s[1]), x2 = Vector256.Create(s[2]), x3 = Vector256.Create(s[3]);
            Vector256<uint> x4 = Vector256.Create(s[4]), x5 = Vector256.Create(s[5]), x6 = Vector256.Create(s[6]), x7 = Vector256.Create(s[7]);
            Vector256<uint> x8 = Vector256.Create(s[8]), x9 = Vector256.Create(s[9]), x10 = Vector256.Create(s[10]), x11 = Vector256.Create(s[11]);
            Vector256<uint> x12 = ctr, x13 = Vector256.Create(s[13]), x14 = Vector256.Create(s[14]), x15 = Vector256.Create(s[15]);
            for (int i = 0; i < 10; i++)
            {
                // Columns.
                x0 += x4; x12 = R16(x12 ^ x0); x8 += x12; x4 = R12(x4 ^ x8); x0 += x4; x12 = R8(x12 ^ x0); x8 += x12; x4 = R7(x4 ^ x8);
                x1 += x5; x13 = R16(x13 ^ x1); x9 += x13; x5 = R12(x5 ^ x9); x1 += x5; x13 = R8(x13 ^ x1); x9 += x13; x5 = R7(x5 ^ x9);
                x2 += x6; x14 = R16(x14 ^ x2); x10 += x14; x6 = R12(x6 ^ x10); x2 += x6; x14 = R8(x14 ^ x2); x10 += x14; x6 = R7(x6 ^ x10);
                x3 += x7; x15 = R16(x15 ^ x3); x11 += x15; x7 = R12(x7 ^ x11); x3 += x7; x15 = R8(x15 ^ x3); x11 += x15; x7 = R7(x7 ^ x11);

                // Diagonals.
                x0 += x5; x15 = R16(x15 ^ x0); x10 += x15; x5 = R12(x5 ^ x10); x0 += x5; x15 = R8(x15 ^ x0); x10 += x15; x5 = R7(x5 ^ x10);
                x1 += x6; x12 = R16(x12 ^ x1); x11 += x12; x6 = R12(x6 ^ x11); x1 += x6; x12 = R8(x12 ^ x1); x11 += x12; x6 = R7(x6 ^ x11);
                x2 += x7; x13 = R16(x13 ^ x2); x8 += x13; x7 = R12(x7 ^ x8); x2 += x7; x13 = R8(x13 ^ x2); x8 += x13; x7 = R7(x7 ^ x8);
                x3 += x4; x14 = R16(x14 ^ x3); x9 += x14; x4 = R12(x4 ^ x9); x3 += x4; x14 = R8(x14 ^ x3); x9 += x14; x4 = R7(x4 ^ x9);
            }
            x0 += Vector256.Create(s[0]);
            x1 += Vector256.Create(s[1]);
            x2 += Vector256.Create(s[2]);
            x3 += Vector256.Create(s[3]);
            x4 += Vector256.Create(s[4]);
            x5 += Vector256.Create(s[5]);
            x6 += Vector256.Create(s[6]);
            x7 += Vector256.Create(s[7]);
            x8 += Vector256.Create(s[8]);
            x9 += Vector256.Create(s[9]);
            x10 += Vector256.Create(s[10]);
            x11 += Vector256.Create(s[11]);
            x12 += Vector256.Create(s[12]) + lanes;
            x13 += Vector256.Create(s[13]);
            x14 += Vector256.Create(s[14]);
            x15 += Vector256.Create(s[15]);
            Emit8(x0, x1, x2, x3, x4, x5, x6, x7, src.Slice(off, 512), dst.Slice(off, 512), 0);
            Emit8(x8, x9, x10, x11, x12, x13, x14, x15, src.Slice(off, 512), dst.Slice(off, 512), 32);
            s[12] += 8;
            off += 512;
        }
        return off;
    }

    // Fewer than 512 bytes: one eight-block step into a keystream buffer,
    // then XOR. Returns the bytes done (all of src).
    private static int XorTail512(Span<uint> s, ReadOnlySpan<byte> src, Span<byte> dst)
    {
        Span<byte> ks = stackalloc byte[512];
        ks.Clear();
        uint ctr = s[12];
        Xor512(s, ks, ks);
        s[12] = ctr + (uint)((src.Length + 63) / 64);
        int i = 0;
        for (; i + 32 <= src.Length; i += 32)
        {
            (Vector256.Create(src.Slice(i, 32)) ^ Vector256.Create((ReadOnlySpan<byte>)ks.Slice(i, 32))).CopyTo(dst.Slice(i, 32));
        }
        for (; i < src.Length; i++)
        {
            dst[i] = (byte)(src[i] ^ ks[i]);
        }
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(ks);
        return src.Length;
    }

    // Transposes eight word vectors and XORs half of each of the eight
    // blocks (32 bytes at half) into dst.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Emit8(Vector256<uint> a, Vector256<uint> b, Vector256<uint> c, Vector256<uint> d, Vector256<uint> e, Vector256<uint> f, Vector256<uint> g, Vector256<uint> h, ReadOnlySpan<byte> src, Span<byte> dst, int half)
    {
        Vector256<uint> t0 = Avx2.UnpackLow(a, b), t1 = Avx2.UnpackHigh(a, b);
        Vector256<uint> t2 = Avx2.UnpackLow(c, d), t3 = Avx2.UnpackHigh(c, d);
        Vector256<uint> t4 = Avx2.UnpackLow(e, f), t5 = Avx2.UnpackHigh(e, f);
        Vector256<uint> t6 = Avx2.UnpackLow(g, h), t7 = Avx2.UnpackHigh(g, h);
        Vector256<uint> u0 = Avx2.UnpackLow(t0.AsUInt64(), t2.AsUInt64()).AsUInt32();
        Vector256<uint> u1 = Avx2.UnpackHigh(t0.AsUInt64(), t2.AsUInt64()).AsUInt32();
        Vector256<uint> u2 = Avx2.UnpackLow(t1.AsUInt64(), t3.AsUInt64()).AsUInt32();
        Vector256<uint> u3 = Avx2.UnpackHigh(t1.AsUInt64(), t3.AsUInt64()).AsUInt32();
        Vector256<uint> u4 = Avx2.UnpackLow(t4.AsUInt64(), t6.AsUInt64()).AsUInt32();
        Vector256<uint> u5 = Avx2.UnpackHigh(t4.AsUInt64(), t6.AsUInt64()).AsUInt32();
        Vector256<uint> u6 = Avx2.UnpackLow(t5.AsUInt64(), t7.AsUInt64()).AsUInt32();
        Vector256<uint> u7 = Avx2.UnpackHigh(t5.AsUInt64(), t7.AsUInt64()).AsUInt32();
        Put(src, dst, (0 * 64) + half, Avx2.Permute2x128(u0, u4, 0x20));
        Put(src, dst, (1 * 64) + half, Avx2.Permute2x128(u1, u5, 0x20));
        Put(src, dst, (2 * 64) + half, Avx2.Permute2x128(u2, u6, 0x20));
        Put(src, dst, (3 * 64) + half, Avx2.Permute2x128(u3, u7, 0x20));
        Put(src, dst, (4 * 64) + half, Avx2.Permute2x128(u0, u4, 0x31));
        Put(src, dst, (5 * 64) + half, Avx2.Permute2x128(u1, u5, 0x31));
        Put(src, dst, (6 * 64) + half, Avx2.Permute2x128(u2, u6, 0x31));
        Put(src, dst, (7 * 64) + half, Avx2.Permute2x128(u3, u7, 0x31));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Put(ReadOnlySpan<byte> src, Span<byte> dst, int at, Vector256<uint> ks) =>
        (Vector256.Create(src.Slice(at, 32)) ^ ks.AsByte()).CopyTo(dst.Slice(at, 32));
}
