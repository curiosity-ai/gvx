// Port of crypto/ecdh's x25519ScalarMult (x25519.go) over the field
// arithmetic of crypto/internal/fips140/edwards25519/field (fe.go,
// fe_generic.go), which golang.org/x/crypto/curve25519 calls.
//
// Every operation runs in constant time: no branch or memory index depends
// on secret data. Products use Math.BigMul, a single widening multiply.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace Gvx.Wireguard.Crypto;

/// <summary>X25519 Diffie-Hellman (RFC 7748).</summary>
public static class X25519
{
    /// <summary>The scalar and point size in bytes.</summary>
    public const int Size = 32;

    private const ulong MaskLow51 = (1UL << 51) - 1;

    private struct Fe
    {
        public ulong L0, L1, L2, L3, L4;
    }

    /// <summary>
    /// Computes scalar * point into dst (curve25519.ScalarMult). Returns
    /// false, with dst zeroed, when the result is the all-zero value (a
    /// low-order point).
    /// </summary>
    public static bool ScalarMult(Span<byte> dst, ReadOnlySpan<byte> scalar, ReadOnlySpan<byte> point)
    {
        if (dst.Length != Size || scalar.Length != Size || point.Length != Size)
        {
            ThrowSize();
        }
        Ladder(dst, scalar, point);
        int acc = 0;
        for (int i = 0; i < Size; i++)
        {
            acc |= dst[i];
        }
        if (acc == 0)
        {
            return false;
        }
        return true;
    }

    /// <summary>Computes scalar * 9 into dst (curve25519.ScalarBaseMult).</summary>
    public static void ScalarBaseMult(Span<byte> dst, ReadOnlySpan<byte> scalar)
    {
        Span<byte> basepoint = stackalloc byte[Size];
        basepoint.Clear();
        basepoint[0] = 9;
        if (dst.Length != Size || scalar.Length != Size)
        {
            ThrowSize();
        }
        Ladder(dst, scalar, basepoint);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowSize() => throw new ArgumentException("x25519: scalar, point, and output must be 32 bytes");

    private static void Ladder(Span<byte> dst, ReadOnlySpan<byte> scalar, ReadOnlySpan<byte> point)
    {
        Span<byte> e = stackalloc byte[Size];
        scalar.CopyTo(e);
        e[0] &= 248;
        e[31] &= 127;
        e[31] |= 64;

        Fe x1 = FromBytes(point);
        Fe x2 = One();
        Fe z2 = default;
        Fe x3 = x1;
        Fe z3 = One();
        Fe tmp0, tmp1;
        int swap = 0;
        for (int pos = 254; pos >= 0; pos--)
        {
            int b = (e[pos >> 3] >> (pos & 7)) & 1;
            swap ^= b;
            Swap(ref x2, ref x3, swap);
            Swap(ref z2, ref z3, swap);
            swap = b;

            tmp0 = Sub(x3, z3);
            tmp1 = Sub(x2, z2);
            x2 = Add(x2, z2);
            z2 = Add(x3, z3);
            z3 = Mul(tmp0, x2);
            z2 = Mul(z2, tmp1);
            tmp0 = Sqr(tmp1);
            tmp1 = Sqr(x2);
            x3 = Add(z3, z2);
            z2 = Sub(z3, z2);
            x2 = Mul(tmp1, tmp0);
            tmp1 = Sub(tmp1, tmp0);
            z2 = Sqr(z2);
            z3 = Mult32(tmp1, 121666);
            x3 = Sqr(x3);
            tmp0 = Add(tmp0, z3);
            z3 = Mul(x1, z2);
            z2 = Mul(tmp1, tmp0);
        }
        Swap(ref x2, ref x3, swap);
        Swap(ref z2, ref z3, swap);
        z2 = Invert(z2);
        x2 = Mul(x2, z2);
        ToBytes(x2, dst);

        CryptographicOperations.ZeroMemory(e);
        x1 = x2 = x3 = z2 = z3 = tmp0 = tmp1 = default;
    }

    private static Fe One() => new() { L0 = 1 };

    private static Fe FromBytes(ReadOnlySpan<byte> x)
    {
        Fe v;
        v.L0 = BinaryPrimitives.ReadUInt64LittleEndian(x) & MaskLow51;
        v.L1 = (BinaryPrimitives.ReadUInt64LittleEndian(x[6..]) >> 3) & MaskLow51;
        v.L2 = (BinaryPrimitives.ReadUInt64LittleEndian(x[12..]) >> 6) & MaskLow51;
        v.L3 = (BinaryPrimitives.ReadUInt64LittleEndian(x[19..]) >> 1) & MaskLow51;
        v.L4 = (BinaryPrimitives.ReadUInt64LittleEndian(x[24..]) >> 12) & MaskLow51;
        return v;
    }

    private static void ToBytes(Fe v, Span<byte> output)
    {
        Fe t = Reduce(v);
        output.Clear();
        Span<byte> buf = stackalloc byte[8];
        Span<ulong> limbs = [t.L0, t.L1, t.L2, t.L3, t.L4];
        for (int i = 0; i < 5; i++)
        {
            int bitsOffset = i * 51;
            BinaryPrimitives.WriteUInt64LittleEndian(buf, limbs[i] << (bitsOffset % 8));
            for (int j = 0; j < 8; j++)
            {
                int off = (bitsOffset / 8) + j;
                if (off >= output.Length)
                {
                    break;
                }
                output[off] |= buf[j];
            }
        }
        limbs.Clear();
        buf.Clear();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Fe Carry(Fe v)
    {
        ulong c0 = v.L0 >> 51, c1 = v.L1 >> 51, c2 = v.L2 >> 51, c3 = v.L3 >> 51, c4 = v.L4 >> 51;
        Fe r;
        r.L0 = (v.L0 & MaskLow51) + (c4 * 19);
        r.L1 = (v.L1 & MaskLow51) + c0;
        r.L2 = (v.L2 & MaskLow51) + c1;
        r.L3 = (v.L3 & MaskLow51) + c2;
        r.L4 = (v.L4 & MaskLow51) + c3;
        return r;
    }

    private static Fe Reduce(Fe v)
    {
        v = Carry(v);
        ulong c = (v.L0 + 19) >> 51;
        c = (v.L1 + c) >> 51;
        c = (v.L2 + c) >> 51;
        c = (v.L3 + c) >> 51;
        c = (v.L4 + c) >> 51;
        v.L0 += 19 * c;
        v.L1 += v.L0 >> 51;
        v.L0 &= MaskLow51;
        v.L2 += v.L1 >> 51;
        v.L1 &= MaskLow51;
        v.L3 += v.L2 >> 51;
        v.L2 &= MaskLow51;
        v.L4 += v.L3 >> 51;
        v.L3 &= MaskLow51;
        v.L4 &= MaskLow51;
        return v;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Fe Add(Fe a, Fe b)
    {
        Fe v;
        v.L0 = a.L0 + b.L0;
        v.L1 = a.L1 + b.L1;
        v.L2 = a.L2 + b.L2;
        v.L3 = a.L3 + b.L3;
        v.L4 = a.L4 + b.L4;
        return Carry(v);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Fe Sub(Fe a, Fe b)
    {
        Fe v;
        v.L0 = (a.L0 + 0xFFFFFFFFFFFDAUL) - b.L0;
        v.L1 = (a.L1 + 0xFFFFFFFFFFFFEUL) - b.L1;
        v.L2 = (a.L2 + 0xFFFFFFFFFFFFEUL) - b.L2;
        v.L3 = (a.L3 + 0xFFFFFFFFFFFFEUL) - b.L3;
        v.L4 = (a.L4 + 0xFFFFFFFFFFFFEUL) - b.L4;
        return Carry(v);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Swap(ref Fe v, ref Fe u, int cond)
    {
        ulong m = ~((ulong)cond - 1);
        ulong t = m & (v.L0 ^ u.L0);
        v.L0 ^= t;
        u.L0 ^= t;
        t = m & (v.L1 ^ u.L1);
        v.L1 ^= t;
        u.L1 ^= t;
        t = m & (v.L2 ^ u.L2);
        v.L2 ^= t;
        u.L2 ^= t;
        t = m & (v.L3 ^ u.L3);
        v.L3 ^= t;
        u.L3 ^= t;
        t = m & (v.L4 ^ u.L4);
        v.L4 ^= t;
        u.L4 ^= t;
    }

    // A 128-bit accumulator: (hi, lo).
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void MulAdd(ref ulong hi, ref ulong lo, ulong a, ulong b)
    {
        ulong h = Math.BigMul(a, b, out ulong l);
        ulong nlo = lo + l;
        ulong carry = ((lo & l) | ((lo | l) & ~nlo)) >> 63;
        lo = nlo;
        hi = hi + h + carry;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong Shr51(ulong hi, ulong lo) => (hi << 13) | (lo >> 51);

    private static Fe Finish(ulong r0h, ulong r0l, ulong r1h, ulong r1l, ulong r2h, ulong r2l, ulong r3h, ulong r3l, ulong r4h, ulong r4l)
    {
        ulong c0 = Shr51(r0h, r0l), c1 = Shr51(r1h, r1l), c2 = Shr51(r2h, r2l), c3 = Shr51(r3h, r3l), c4 = Shr51(r4h, r4l);
        Fe v;
        v.L0 = (r0l & MaskLow51) + (c4 * 19);
        v.L1 = (r1l & MaskLow51) + c0;
        v.L2 = (r2l & MaskLow51) + c1;
        v.L3 = (r3l & MaskLow51) + c2;
        v.L4 = (r4l & MaskLow51) + c3;
        return Carry(v);
    }

    private static Fe Mul(Fe a, Fe b)
    {
        ulong a0 = a.L0, a1 = a.L1, a2 = a.L2, a3 = a.L3, a4 = a.L4;
        ulong b0 = b.L0, b1 = b.L1, b2 = b.L2, b3 = b.L3, b4 = b.L4;
        ulong a1_19 = a1 * 19, a2_19 = a2 * 19, a3_19 = a3 * 19, a4_19 = a4 * 19;

        ulong r0h = 0, r0l = 0, r1h = 0, r1l = 0, r2h = 0, r2l = 0, r3h = 0, r3l = 0, r4h = 0, r4l = 0;
        MulAdd(ref r0h, ref r0l, a0, b0);
        MulAdd(ref r0h, ref r0l, a1_19, b4);
        MulAdd(ref r0h, ref r0l, a2_19, b3);
        MulAdd(ref r0h, ref r0l, a3_19, b2);
        MulAdd(ref r0h, ref r0l, a4_19, b1);

        MulAdd(ref r1h, ref r1l, a0, b1);
        MulAdd(ref r1h, ref r1l, a1, b0);
        MulAdd(ref r1h, ref r1l, a2_19, b4);
        MulAdd(ref r1h, ref r1l, a3_19, b3);
        MulAdd(ref r1h, ref r1l, a4_19, b2);

        MulAdd(ref r2h, ref r2l, a0, b2);
        MulAdd(ref r2h, ref r2l, a1, b1);
        MulAdd(ref r2h, ref r2l, a2, b0);
        MulAdd(ref r2h, ref r2l, a3_19, b4);
        MulAdd(ref r2h, ref r2l, a4_19, b3);

        MulAdd(ref r3h, ref r3l, a0, b3);
        MulAdd(ref r3h, ref r3l, a1, b2);
        MulAdd(ref r3h, ref r3l, a2, b1);
        MulAdd(ref r3h, ref r3l, a3, b0);
        MulAdd(ref r3h, ref r3l, a4_19, b4);

        MulAdd(ref r4h, ref r4l, a0, b4);
        MulAdd(ref r4h, ref r4l, a1, b3);
        MulAdd(ref r4h, ref r4l, a2, b2);
        MulAdd(ref r4h, ref r4l, a3, b1);
        MulAdd(ref r4h, ref r4l, a4, b0);

        return Finish(r0h, r0l, r1h, r1l, r2h, r2l, r3h, r3l, r4h, r4l);
    }

    private static Fe Sqr(Fe a)
    {
        ulong l0 = a.L0, l1 = a.L1, l2 = a.L2, l3 = a.L3, l4 = a.L4;
        ulong l0_2 = l0 * 2, l1_2 = l1 * 2;
        ulong l1_38 = l1 * 38, l2_38 = l2 * 38, l3_38 = l3 * 38;
        ulong l3_19 = l3 * 19, l4_19 = l4 * 19;

        ulong r0h = 0, r0l = 0, r1h = 0, r1l = 0, r2h = 0, r2l = 0, r3h = 0, r3l = 0, r4h = 0, r4l = 0;
        MulAdd(ref r0h, ref r0l, l0, l0);
        MulAdd(ref r0h, ref r0l, l1_38, l4);
        MulAdd(ref r0h, ref r0l, l2_38, l3);

        MulAdd(ref r1h, ref r1l, l0_2, l1);
        MulAdd(ref r1h, ref r1l, l2_38, l4);
        MulAdd(ref r1h, ref r1l, l3_19, l3);

        MulAdd(ref r2h, ref r2l, l0_2, l2);
        MulAdd(ref r2h, ref r2l, l1, l1);
        MulAdd(ref r2h, ref r2l, l3_38, l4);

        MulAdd(ref r3h, ref r3l, l0_2, l3);
        MulAdd(ref r3h, ref r3l, l1_2, l2);
        MulAdd(ref r3h, ref r3l, l4_19, l4);

        MulAdd(ref r4h, ref r4l, l0_2, l4);
        MulAdd(ref r4h, ref r4l, l1_2, l3);
        MulAdd(ref r4h, ref r4l, l2, l2);

        return Finish(r0h, r0l, r1h, r1l, r2h, r2l, r3h, r3l, r4h, r4l);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Mul51(ulong a, uint b, out ulong lo, out ulong hi)
    {
        ulong mh = Math.BigMul(a, b, out ulong ml);
        lo = ml & MaskLow51;
        hi = (mh << 13) | (ml >> 51);
    }

    private static Fe Mult32(Fe x, uint y)
    {
        Mul51(x.L0, y, out ulong x0lo, out ulong x0hi);
        Mul51(x.L1, y, out ulong x1lo, out ulong x1hi);
        Mul51(x.L2, y, out ulong x2lo, out ulong x2hi);
        Mul51(x.L3, y, out ulong x3lo, out ulong x3hi);
        Mul51(x.L4, y, out ulong x4lo, out ulong x4hi);
        Fe v;
        v.L0 = x0lo + (19 * x4hi);
        v.L1 = x1lo + x0hi;
        v.L2 = x2lo + x1hi;
        v.L3 = x3lo + x2hi;
        v.L4 = x4lo + x3hi;
        return v;
    }

    private static Fe SqrN(Fe t, int n)
    {
        for (int i = 0; i < n; i++)
        {
            t = Sqr(t);
        }
        return t;
    }

    private static Fe Invert(Fe z)
    {
        Fe z2 = Sqr(z);
        Fe t = Sqr(z2);
        t = Sqr(t);
        Fe z9 = Mul(t, z);
        Fe z11 = Mul(z9, z2);
        t = Sqr(z11);
        Fe z2_5_0 = Mul(t, z9);
        t = SqrN(Sqr(z2_5_0), 4);
        Fe z2_10_0 = Mul(t, z2_5_0);
        t = SqrN(Sqr(z2_10_0), 9);
        Fe z2_20_0 = Mul(t, z2_10_0);
        t = SqrN(Sqr(z2_20_0), 19);
        t = Mul(t, z2_20_0);
        t = SqrN(Sqr(t), 9);
        Fe z2_50_0 = Mul(t, z2_10_0);
        t = SqrN(Sqr(z2_50_0), 49);
        Fe z2_100_0 = Mul(t, z2_50_0);
        t = SqrN(Sqr(z2_100_0), 99);
        t = Mul(t, z2_100_0);
        t = SqrN(Sqr(t), 49);
        t = Mul(t, z2_50_0);
        t = SqrN(t, 5);
        return Mul(t, z11);
    }
}
