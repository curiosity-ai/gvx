// A four-way Poly1305 for AVX2. golang.org/x/crypto/internal/poly1305 has
// no vector code; its amd64 assembly runs the 64-bit limbs of
// sum_generic.go. This is the classic radix-2^26 method (poly1305-donna's
// SIMD form) with eight lanes in two independent chains, so that one
// chain's multiply hides the other's latency: each lane holds an
// accumulator of five 26-bit limbs in 64-bit words, every 128-byte step
// multiplies all lanes by r^8 with vpmuludq and adds the next eight
// blocks, and the end multiplies the lanes by r^8 down to r and sums them.
// The result is the same field element as the scalar Horner evaluation, so
// the tags are identical. Every step is branch-free and independent of the
// data, so it runs in constant time.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace Gvx.Wireguard.Crypto;

public static partial class ChaChaPoly
{
    /// <summary>
    /// The shortest input for the vector path. Below it, the setup (r^2,
    /// r^3, and r^4) costs more than the four-way loop saves.
    /// </summary>
    internal const int Avx2Threshold = 256;

    private partial struct Poly1305
    {
        private const ulong Mask26 = 0x3ffffff;

        // The five 26-bit limbs of a value below 2^130 + small.
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Limbs(ulong h0, ulong h1, ulong h2, out ulong l0, out ulong l1, out ulong l2, out ulong l3, out ulong l4)
        {
            l0 = h0 & Mask26;
            l1 = (h0 >> 26) & Mask26;
            l2 = ((h0 >> 52) | (h1 << 12)) & Mask26;
            l3 = (h1 >> 14) & Mask26;
            l4 = (h1 >> 40) | (h2 << 24);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector256<ulong> Mul(Vector256<ulong> a, Vector256<ulong> b) => Avx2.Multiply(a.AsUInt32(), b.AsUInt32());

        // d = h * r in radix 2^26, with s = 5r, then a carry pass that leaves
        // every limb below 2^26 + 2^10. The carries run in two interleaved
        // chains (0 to 1 to 2 to 3 and 3 to 4 to 0 to 1), which halves the
        // latency of the sequential pass.
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void MulVec(
            ref Vector256<ulong> h0, ref Vector256<ulong> h1, ref Vector256<ulong> h2, ref Vector256<ulong> h3, ref Vector256<ulong> h4,
            Vector256<ulong> r0, Vector256<ulong> r1, Vector256<ulong> r2, Vector256<ulong> r3, Vector256<ulong> r4,
            Vector256<ulong> s1, Vector256<ulong> s2, Vector256<ulong> s3, Vector256<ulong> s4)
        {
            Vector256<ulong> d0 = Mul(h0, r0) + Mul(h1, s4) + Mul(h2, s3) + Mul(h3, s2) + Mul(h4, s1);
            Vector256<ulong> d1 = Mul(h0, r1) + Mul(h1, r0) + Mul(h2, s4) + Mul(h3, s3) + Mul(h4, s2);
            Vector256<ulong> d2 = Mul(h0, r2) + Mul(h1, r1) + Mul(h2, r0) + Mul(h3, s4) + Mul(h4, s3);
            Vector256<ulong> d3 = Mul(h0, r3) + Mul(h1, r2) + Mul(h2, r1) + Mul(h3, r0) + Mul(h4, s4);
            Vector256<ulong> d4 = Mul(h0, r4) + Mul(h1, r3) + Mul(h2, r2) + Mul(h3, r1) + Mul(h4, r0);
            Vector256<ulong> m = Vector256.Create(Mask26);
            Vector256<ulong> c0 = Avx2.ShiftRightLogical(d0, 26);
            Vector256<ulong> c3 = Avx2.ShiftRightLogical(d3, 26);
            d0 &= m;
            d3 &= m;
            d1 += c0;
            d4 += c3;
            Vector256<ulong> c1 = Avx2.ShiftRightLogical(d1, 26);
            Vector256<ulong> c4 = Avx2.ShiftRightLogical(d4, 26);
            d1 &= m;
            d4 &= m;
            d2 += c1;
            d0 += c4 + Avx2.ShiftLeftLogical(c4, 2);
            Vector256<ulong> c2 = Avx2.ShiftRightLogical(d2, 26);
            c0 = Avx2.ShiftRightLogical(d0, 26);
            d2 &= m;
            d0 &= m;
            d3 += c2;
            d1 += c0;
            c3 = Avx2.ShiftRightLogical(d3, 26);
            d3 &= m;
            d4 += c3;
            h0 = d0;
            h1 = d1;
            h2 = d2;
            h3 = d3;
            h4 = d4;
        }

        // Adds the four blocks at msg[off..off+64] to the lanes: unpacking
        // 64-bit words keeps the 128-bit halves apart, so the lanes get
        // blocks 0, 2, 1, 3.
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void AddBlocks(ReadOnlySpan<byte> msg, int off, Vector256<ulong> m, Vector256<ulong> hibit,
            ref Vector256<ulong> h0, ref Vector256<ulong> h1, ref Vector256<ulong> h2, ref Vector256<ulong> h3, ref Vector256<ulong> h4)
        {
            Vector256<ulong> v0 = Vector256.Create(msg.Slice(off, 32)).AsUInt64();
            Vector256<ulong> v1 = Vector256.Create(msg.Slice(off + 32, 32)).AsUInt64();
            Vector256<ulong> lo = Avx2.UnpackLow(v0, v1);
            Vector256<ulong> hi = Avx2.UnpackHigh(v0, v1);
            h0 += lo & m;
            h1 += Avx2.ShiftRightLogical(lo, 26) & m;
            h2 += (Avx2.ShiftRightLogical(lo, 52) | Avx2.ShiftLeftLogical(hi, 12)) & m;
            h3 += Avx2.ShiftRightLogical(hi, 14) & m;
            h4 += Avx2.ShiftRightLogical(hi, 40) | hibit;
        }

        /// <summary>
        /// Absorbs the whole 64-byte groups of msg (at least two) and returns
        /// the bytes it absorbed. The caller absorbs the rest.
        /// </summary>
        private int UpdateAvx2(ReadOnlySpan<byte> msg)
        {
            // The powers r to r^4 come from the scalar multiply, partially
            // reduced; vector lanes need no canonical form, only limbs below
            // 2^27, which keep every product sum below 2^64. pb holds the
            // lanes (r^4, r^2, r^3, r) of chain B's last multiply; one vector
            // multiply by r^4 gives chain A's (r^8, r^6, r^7, r^5), whose lane
            // 0 is the step multiplier r^8.
            ulong r0 = _r0, r1 = _r1;
            ulong p0 = r0, p1 = r1, p2 = 0;
            Limbs(p0, p1, p2, out ulong x0, out ulong x1, out ulong x2, out ulong x3, out ulong x4);
            MulR(ref p0, ref p1, ref p2, r0, r1);
            Limbs(p0, p1, p2, out ulong y0, out ulong y1, out ulong y2, out ulong y3, out ulong y4);
            MulR(ref p0, ref p1, ref p2, r0, r1);
            Limbs(p0, p1, p2, out ulong z0, out ulong z1, out ulong z2, out ulong z3, out ulong z4);
            MulR(ref p0, ref p1, ref p2, r0, r1);
            Limbs(p0, p1, p2, out ulong w0, out ulong w1, out ulong w2, out ulong w3, out ulong w4);
            Vector256<ulong> pb0 = Vector256.Create(w0, y0, z0, x0);
            Vector256<ulong> pb1 = Vector256.Create(w1, y1, z1, x1);
            Vector256<ulong> pb2 = Vector256.Create(w2, y2, z2, x2);
            Vector256<ulong> pb3 = Vector256.Create(w3, y3, z3, x3);
            Vector256<ulong> pb4 = Vector256.Create(w4, y4, z4, x4);
            Vector256<ulong> pa0 = pb0, pa1 = pb1, pa2 = pb2, pa3 = pb3, pa4 = pb4;
            {
                Vector256<ulong> q0 = Vector256.Create(w0), q1 = Vector256.Create(w1), q2 = Vector256.Create(w2), q3 = Vector256.Create(w3), q4 = Vector256.Create(w4);
                MulVec(ref pa0, ref pa1, ref pa2, ref pa3, ref pa4, q0, q1, q2, q3, q4, q1 * 5, q2 * 5, q3 * 5, q4 * 5);
            }

            int groups = msg.Length / 64;
            Vector256<ulong> m = Vector256.Create(Mask26);
            Vector256<ulong> hibit = Vector256.Create(1UL << 24);

            // Chain A holds blocks 0 to 3 of each 128-byte step, chain B
            // blocks 4 to 7. With an odd count of groups, the first group
            // goes into chain B after a step of zeros, which adds nothing.
            // The accumulator h joins lane 0 of the first block.
            Limbs(_h0, _h1, _h2, out ulong g0, out ulong g1, out ulong g2, out ulong g3, out ulong g4);
            Vector256<ulong> a0 = default, a1 = default, a2 = default, a3 = default, a4 = default;
            Vector256<ulong> b0 = default, b1 = default, b2 = default, b3 = default, b4 = default;
            int off = 0;
            if ((groups & 1) != 0)
            {
                b0 = Vector256.Create(g0, 0, 0, 0);
                b1 = Vector256.Create(g1, 0, 0, 0);
                b2 = Vector256.Create(g2, 0, 0, 0);
                b3 = Vector256.Create(g3, 0, 0, 0);
                b4 = Vector256.Create(g4, 0, 0, 0);
                AddBlocks(msg, 0, m, hibit, ref b0, ref b1, ref b2, ref b3, ref b4);
                off = 64;
            }
            else
            {
                a0 = Vector256.Create(g0, 0, 0, 0);
                a1 = Vector256.Create(g1, 0, 0, 0);
                a2 = Vector256.Create(g2, 0, 0, 0);
                a3 = Vector256.Create(g3, 0, 0, 0);
                a4 = Vector256.Create(g4, 0, 0, 0);
                AddBlocks(msg, 0, m, hibit, ref a0, ref a1, ref a2, ref a3, ref a4);
                AddBlocks(msg, 64, m, hibit, ref b0, ref b1, ref b2, ref b3, ref b4);
                off = 128;
            }

            Vector256<ulong> R0 = Avx2.Permute4x64(pa0, 0), R1 = Avx2.Permute4x64(pa1, 0), R2 = Avx2.Permute4x64(pa2, 0), R3 = Avx2.Permute4x64(pa3, 0), R4 = Avx2.Permute4x64(pa4, 0);
            Vector256<ulong> S1 = R1 * 5, S2 = R2 * 5, S3 = R3 * 5, S4 = R4 * 5;
            int end = groups * 64;
            while (off < end)
            {
                MulVec(ref a0, ref a1, ref a2, ref a3, ref a4, R0, R1, R2, R3, R4, S1, S2, S3, S4);
                MulVec(ref b0, ref b1, ref b2, ref b3, ref b4, R0, R1, R2, R3, R4, S1, S2, S3, S4);
                AddBlocks(msg, off, m, hibit, ref a0, ref a1, ref a2, ref a3, ref a4);
                AddBlocks(msg, off + 64, m, hibit, ref b0, ref b1, ref b2, ref b3, ref b4);
                off += 128;
            }

            // The lanes hold blocks 0, 2, 1, 3 of their half: chain A takes
            // r^8, r^6, r^7, r^5 and chain B r^4, r^2, r^3, r.
            MulVec(ref a0, ref a1, ref a2, ref a3, ref a4, pa0, pa1, pa2, pa3, pa4, pa1 * 5, pa2 * 5, pa3 * 5, pa4 * 5);
            MulVec(ref b0, ref b1, ref b2, ref b3, ref b4, pb0, pb1, pb2, pb3, pb4, pb1 * 5, pb2 * 5, pb3 * 5, pb4 * 5);
            Vector256<ulong> h0 = a0 + b0, h1 = a1 + b1, h2 = a2 + b2, h3 = a3 + b3, h4 = a4 + b4;
            ulong l0 = Vector256.Sum(h0), l1 = Vector256.Sum(h1), l2 = Vector256.Sum(h2), l3 = Vector256.Sum(h3), l4 = Vector256.Sum(h4);

            // h = l0 + l1 2^26 + l2 2^52 + l3 2^78 + l4 2^104, summed with
            // carries, so the limbs need no normalization.
            ulong t0 = l0;
            ulong t1 = 0, t2 = 0;
            t0 = Add(t0, l1 << 26, 0, out ulong cy);
            t1 = Add(t1, l1 >> 38, cy, out cy);
            t2 += cy;
            t0 = Add(t0, l2 << 52, 0, out cy);
            t1 = Add(t1, l2 >> 12, cy, out cy);
            t2 += cy;
            t1 = Add(t1, l3 << 14, 0, out cy);
            t2 += cy + (l3 >> 50);
            t1 = Add(t1, l4 << 40, 0, out cy);
            t2 += cy + (l4 >> 24);
            // Fold the bits above 2^130, so h2 stays small enough for the
            // 64-bit products h2 r0 and h2 r1 of MulR and for Final.
            ulong f = (t2 >> 2) * 5;
            t2 &= 3;
            t0 = Add(t0, f, 0, out cy);
            t1 = Add(t1, 0, cy, out cy);
            t2 += cy;
            _h0 = t0;
            _h1 = t1;
            _h2 = t2;
            return off;
        }
    }
}
