// Port of golang.org/x/crypto/chacha20poly1305 (chacha20poly1305.go,
// chacha20poly1305_generic.go, xchacha20poly1305.go), golang.org/x/crypto/
// chacha20 (chacha_generic.go, xor.go, HChaCha20), and golang.org/x/crypto/
// internal/poly1305 (sum_generic.go). RFC 8439 and draft-irtf-cfrg-xchacha.
//
// The keystream runs two blocks at a time in Vector256 rows when the
// hardware accelerates them, one block in Vector128 rows otherwise, and
// scalar code as the last resort; with AVX2, inputs of 448 bytes or more
// take eight blocks per step (ChaChaAvx2.cs), and the first step yields the
// Poly1305 key block with the first data blocks. Poly1305 uses Go's 64-bit
// limbs with Math.BigMul, and a four-lane radix-2^26 AVX2 path for inputs of
// 256 bytes or more (Poly1305Avx2.cs). Every path runs in constant time; the
// tag check XORs the two tags as one vector and tests the difference.

using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Security.Cryptography;

namespace Gvx.Wireguard.Crypto;

/// <summary>The ChaCha20-Poly1305 AEAD in managed code.</summary>
public static partial class ChaChaPoly
{
    /// <summary>The key size (KeySize).</summary>
    public const int KeySize = 32;

    /// <summary>The nonce size (NonceSize).</summary>
    public const int NonceSize = 12;

    /// <summary>The XChaCha20-Poly1305 nonce size (NonceSizeX).</summary>
    public const int NonceSizeX = 24;

    /// <summary>The tag size (Overhead, poly1305.TagSize).</summary>
    public const int TagSize = 16;

    // Tests force the scalar keystream to check it against the vector ones.
    internal static bool ForceScalarForTest;

    /// <summary>
    /// Encrypts plaintext into dst[..plaintext.Length] and writes the tag
    /// after it (Seal). dst may be the plaintext buffer itself.
    /// </summary>
    public static void Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> ad, Span<byte> dst)
    {
        if (key.Length != KeySize || nonce.Length != NonceSize || dst.Length < plaintext.Length + TagSize)
        {
            ThrowArgs();
        }
        Span<uint> state = stackalloc uint[16];
        Init(state, key, nonce);
        Span<byte> ks = plaintext.Length >= FirstEightMin ? stackalloc byte[512] : stackalloc byte[128];
        int first = FirstBlocks(state, ks, plaintext.Length);
        XorFirst(ks, plaintext[..first], dst[..first]);
        XorStream(state, plaintext[first..], dst[first..plaintext.Length]);
        Tag(ks[..32], ad, dst[..plaintext.Length], dst.Slice(plaintext.Length, TagSize));
        ks.Clear();
        state.Clear();
    }

    // The data length from which the first step computes eight blocks.
    private const int FirstEightMin = 448;

    // Writes the Poly1305 key block (counter 0) to ks[..64] and, on the
    // vector paths, the first data blocks after it, in one step: eight
    // blocks when ks has room for them, two otherwise. Returns the data
    // bytes that ks covers; the state's counter then names the next block.
    private static int FirstBlocks(Span<uint> state, Span<byte> ks, int length)
    {
        ks.Clear();
        if (!ForceScalarForTest)
        {
            if (ks.Length == 512 && System.Runtime.Intrinsics.X86.Avx2.IsSupported)
            {
                Xor512(state, ks, ks);
                return Math.Min(length, 448);
            }
            if (Vector256.IsHardwareAccelerated)
            {
                Xor256(state, ks[..128], ks[..128]);
                return Math.Min(length, 64);
            }
        }
        XorStream(state, ks[..64], ks[..64]);
        state[12] = 1;
        return 0;
    }

    // dst = src ^ ks[64..], for the first data blocks.
    private static void XorFirst(ReadOnlySpan<byte> ks, ReadOnlySpan<byte> src, Span<byte> dst)
    {
        ks = ks[64..];
        int i = 0;
        for (; i + 32 <= src.Length; i += 32)
        {
            (Vector256.Create(src.Slice(i, 32)) ^ Vector256.Create(ks.Slice(i, 32))).CopyTo(dst.Slice(i, 32));
        }
        for (; i < src.Length; i++)
        {
            dst[i] = (byte)(src[i] ^ ks[i]);
        }
    }

    /// <summary>
    /// Authenticates ciphertext (with its tag) and decrypts it into
    /// dst[..ciphertext.Length-16] (Open). Returns false on a bad tag, with dst
    /// left untouched. dst may be the ciphertext buffer itself.
    /// </summary>
    public static bool Open(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> ad, Span<byte> dst)
    {
        if (ciphertext.Length < TagSize)
        {
            return false;
        }
        if (key.Length != KeySize || nonce.Length != NonceSize || dst.Length < ciphertext.Length - TagSize)
        {
            ThrowArgs();
        }
        int n = ciphertext.Length - TagSize;
        Span<uint> state = stackalloc uint[16];
        Init(state, key, nonce);
        Span<byte> ks = n >= FirstEightMin ? stackalloc byte[512] : stackalloc byte[128];
        int first = FirstBlocks(state, ks, n);
        Span<byte> tag = stackalloc byte[TagSize];
        Tag(ks[..32], ad, ciphertext[..n], tag);
        bool ok = TagsEqual(tag, ciphertext.Slice(n, TagSize));
        if (ok)
        {
            XorFirst(ks, ciphertext[..first], dst[..first]);
            XorStream(state, ciphertext[first..n], dst[first..n]);
        }
        ks.Clear();
        state.Clear();
        return ok;
    }

    // One 16-byte XOR and a test of the whole difference: constant time.
    private static bool TagsEqual(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b) =>
        (Vector128.Create(a) ^ Vector128.Create(b)) == Vector128<byte>.Zero;

    /// <summary>XChaCha20-Poly1305 Seal with a 24-byte nonce (NewX).</summary>
    public static void SealX(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> ad, Span<byte> dst)
    {
        if (nonce.Length != NonceSizeX)
        {
            ThrowArgs();
        }
        Span<byte> subKey = stackalloc byte[KeySize];
        HChaCha20(key, nonce[..16], subKey);
        Span<byte> n12 = stackalloc byte[NonceSize];
        n12[..4].Clear();
        nonce[16..].CopyTo(n12[4..]);
        Seal(subKey, n12, plaintext, ad, dst);
        CryptographicOperations.ZeroMemory(subKey);
    }

    /// <summary>XChaCha20-Poly1305 Open with a 24-byte nonce (NewX).</summary>
    public static bool OpenX(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> ad, Span<byte> dst)
    {
        if (nonce.Length != NonceSizeX)
        {
            ThrowArgs();
        }
        Span<byte> subKey = stackalloc byte[KeySize];
        HChaCha20(key, nonce[..16], subKey);
        Span<byte> n12 = stackalloc byte[NonceSize];
        n12[..4].Clear();
        nonce[16..].CopyTo(n12[4..]);
        bool ok = Open(subKey, n12, ciphertext, ad, dst);
        CryptographicOperations.ZeroMemory(subKey);
        return ok;
    }

    /// <summary>Derives a subkey from a key and a 16-byte nonce (chacha20.HChaCha20).</summary>
    public static void HChaCha20(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce16, Span<byte> output)
    {
        if (key.Length != KeySize || nonce16.Length != 16 || output.Length != 32)
        {
            ThrowArgs();
        }
        Span<uint> x = stackalloc uint[16];
        x[0] = 0x61707865;
        x[1] = 0x3320646e;
        x[2] = 0x79622d32;
        x[3] = 0x6b206574;
        for (int i = 0; i < 8; i++)
        {
            x[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(i * 4)..]);
        }
        for (int i = 0; i < 4; i++)
        {
            x[12 + i] = BinaryPrimitives.ReadUInt32LittleEndian(nonce16[(i * 4)..]);
        }
        Rounds(x);
        for (int i = 0; i < 4; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(output[(i * 4)..], x[i]);
            BinaryPrimitives.WriteUInt32LittleEndian(output[(16 + (i * 4))..], x[12 + i]);
        }
        x.Clear();
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowArgs() => throw new ArgumentException("chacha20poly1305: bad key, nonce, or buffer length");

    private static void Init(Span<uint> s, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce)
    {
        s[0] = 0x61707865;
        s[1] = 0x3320646e;
        s[2] = 0x79622d32;
        s[3] = 0x6b206574;
        for (int i = 0; i < 8; i++)
        {
            s[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(i * 4)..]);
        }
        s[12] = 0;
        s[13] = BinaryPrimitives.ReadUInt32LittleEndian(nonce);
        s[14] = BinaryPrimitives.ReadUInt32LittleEndian(nonce[4..]);
        s[15] = BinaryPrimitives.ReadUInt32LittleEndian(nonce[8..]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void QR(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        a += b;
        d = BitOperations.RotateLeft(d ^ a, 16);
        c += d;
        b = BitOperations.RotateLeft(b ^ c, 12);
        a += b;
        d = BitOperations.RotateLeft(d ^ a, 8);
        c += d;
        b = BitOperations.RotateLeft(b ^ c, 7);
    }

    private static void Rounds(Span<uint> x)
    {
        uint x0 = x[0], x1 = x[1], x2 = x[2], x3 = x[3], x4 = x[4], x5 = x[5], x6 = x[6], x7 = x[7];
        uint x8 = x[8], x9 = x[9], x10 = x[10], x11 = x[11], x12 = x[12], x13 = x[13], x14 = x[14], x15 = x[15];
        for (int i = 0; i < 10; i++)
        {
            QR(ref x0, ref x4, ref x8, ref x12);
            QR(ref x1, ref x5, ref x9, ref x13);
            QR(ref x2, ref x6, ref x10, ref x14);
            QR(ref x3, ref x7, ref x11, ref x15);
            QR(ref x0, ref x5, ref x10, ref x15);
            QR(ref x1, ref x6, ref x11, ref x12);
            QR(ref x2, ref x7, ref x8, ref x13);
            QR(ref x3, ref x4, ref x9, ref x14);
        }
        x[0] = x0;
        x[1] = x1;
        x[2] = x2;
        x[3] = x3;
        x[4] = x4;
        x[5] = x5;
        x[6] = x6;
        x[7] = x7;
        x[8] = x8;
        x[9] = x9;
        x[10] = x10;
        x[11] = x11;
        x[12] = x12;
        x[13] = x13;
        x[14] = x14;
        x[15] = x15;
    }

    // Writes one 64-byte keystream block for the state's counter.
    private static void BlockScalar(ReadOnlySpan<uint> s, Span<byte> output)
    {
        Span<uint> x = stackalloc uint[16];
        s.CopyTo(x);
        Rounds(x);
        for (int i = 0; i < 16; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(output[(i * 4)..], x[i] + s[i]);
        }
        x.Clear();
    }

    // Encrypts or decrypts src into dst (which may alias src) from the
    // state's counter, advancing it.
    private static void XorStream(Span<uint> s, ReadOnlySpan<byte> src, Span<byte> dst)
    {
        int off = 0;
        if (!ForceScalarForTest)
        {
            if (System.Runtime.Intrinsics.X86.Avx2.IsSupported && src.Length >= 192)
            {
                off = Xor512(s, src, dst);
                if (src.Length - off >= 192)
                {
                    off += XorTail512(s, src[off..], dst[off..]);
                }
            }
            if (Vector256.IsHardwareAccelerated && src.Length - off >= 128)
            {
                off += Xor256(s, src[off..], dst[off..]);
            }
            if (Vector128.IsHardwareAccelerated && src.Length - off >= 64)
            {
                off += Xor128(s, src[off..], dst[off..]);
            }
        }
        if (off == src.Length)
        {
            return;
        }
        Span<byte> ks = stackalloc byte[64];
        while (off < src.Length)
        {
            BlockScalar(s, ks);
            s[12]++;
            int n = Math.Min(64, src.Length - off);
            for (int i = 0; i < n; i++)
            {
                dst[off + i] = (byte)(src[off + i] ^ ks[i]);
            }
            off += n;
        }
        CryptographicOperations.ZeroMemory(ks);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<uint> Rot(Vector256<uint> v, [System.Diagnostics.CodeAnalysis.ConstantExpected] int n) =>
        Vector256.ShiftLeft(v, n) | Vector256.ShiftRightLogical(v, 32 - n);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<uint> Rot(Vector128<uint> v, [System.Diagnostics.CodeAnalysis.ConstantExpected] int n) =>
        Vector128.ShiftLeft(v, n) | Vector128.ShiftRightLogical(v, 32 - n);

    // Two blocks per step: each row vector holds that row of block n in its
    // low half and of block n+1 in its high half. Returns the bytes done.
    private static int Xor256(Span<uint> s, ReadOnlySpan<byte> src, Span<byte> dst)
    {
        Vector256<uint> a0 = Vector256.Create(Vector128.Create(s[0], s[1], s[2], s[3]), Vector128.Create(s[0], s[1], s[2], s[3]));
        Vector256<uint> b0 = Vector256.Create(Vector128.Create(s[4], s[5], s[6], s[7]), Vector128.Create(s[4], s[5], s[6], s[7]));
        Vector256<uint> c0 = Vector256.Create(Vector128.Create(s[8], s[9], s[10], s[11]), Vector128.Create(s[8], s[9], s[10], s[11]));
        Vector256<uint> d0 = Vector256.Create(Vector128.Create(s[12], s[13], s[14], s[15]), Vector128.Create(s[12] + 1, s[13], s[14], s[15]));
        Vector256<uint> step = Vector256.Create(2u, 0, 0, 0, 2, 0, 0, 0);
        int off = 0;
        while (src.Length - off >= 128)
        {
            Vector256<uint> a = a0, b = b0, c = c0, d = d0;
            if (System.Runtime.Intrinsics.X86.Avx2.IsSupported)
            {
                // vpshufd rotates the rows within each block, and the
                // rotations by 16 and 8 are byte shuffles.
                for (int i = 0; i < 10; i++)
                {
                    a += b;
                    d = R16(d ^ a);
                    c += d;
                    b = R12(b ^ c);
                    a += b;
                    d = R8(d ^ a);
                    c += d;
                    b = R7(b ^ c);
                    b = System.Runtime.Intrinsics.X86.Avx2.Shuffle(b, 0x39);
                    c = System.Runtime.Intrinsics.X86.Avx2.Shuffle(c, 0x4E);
                    d = System.Runtime.Intrinsics.X86.Avx2.Shuffle(d, 0x93);
                    a += b;
                    d = R16(d ^ a);
                    c += d;
                    b = R12(b ^ c);
                    a += b;
                    d = R8(d ^ a);
                    c += d;
                    b = R7(b ^ c);
                    b = System.Runtime.Intrinsics.X86.Avx2.Shuffle(b, 0x93);
                    c = System.Runtime.Intrinsics.X86.Avx2.Shuffle(c, 0x4E);
                    d = System.Runtime.Intrinsics.X86.Avx2.Shuffle(d, 0x39);
                }
            }
            else
            {
                for (int i = 0; i < 10; i++)
                {
                    a += b;
                    d = Rot(d ^ a, 16);
                    c += d;
                    b = Rot(b ^ c, 12);
                    a += b;
                    d = Rot(d ^ a, 8);
                    c += d;
                    b = Rot(b ^ c, 7);
                    b = Vector256.Shuffle(b, Vector256.Create(1u, 2, 3, 0, 5, 6, 7, 4));
                    c = Vector256.Shuffle(c, Vector256.Create(2u, 3, 0, 1, 6, 7, 4, 5));
                    d = Vector256.Shuffle(d, Vector256.Create(3u, 0, 1, 2, 7, 4, 5, 6));
                    a += b;
                    d = Rot(d ^ a, 16);
                    c += d;
                    b = Rot(b ^ c, 12);
                    a += b;
                    d = Rot(d ^ a, 8);
                    c += d;
                    b = Rot(b ^ c, 7);
                    b = Vector256.Shuffle(b, Vector256.Create(3u, 0, 1, 2, 7, 4, 5, 6));
                    c = Vector256.Shuffle(c, Vector256.Create(2u, 3, 0, 1, 6, 7, 4, 5));
                    d = Vector256.Shuffle(d, Vector256.Create(1u, 2, 3, 0, 5, 6, 7, 4));
                }
            }
            a += a0;
            b += b0;
            c += c0;
            d += d0;
            Vector256<byte> k0 = Vector256.Create(a.GetLower(), b.GetLower()).AsByte();
            Vector256<byte> k1 = Vector256.Create(c.GetLower(), d.GetLower()).AsByte();
            Vector256<byte> k2 = Vector256.Create(a.GetUpper(), b.GetUpper()).AsByte();
            Vector256<byte> k3 = Vector256.Create(c.GetUpper(), d.GetUpper()).AsByte();
            (Vector256.Create(src.Slice(off, 32)) ^ k0).CopyTo(dst.Slice(off, 32));
            (Vector256.Create(src.Slice(off + 32, 32)) ^ k1).CopyTo(dst.Slice(off + 32, 32));
            (Vector256.Create(src.Slice(off + 64, 32)) ^ k2).CopyTo(dst.Slice(off + 64, 32));
            (Vector256.Create(src.Slice(off + 96, 32)) ^ k3).CopyTo(dst.Slice(off + 96, 32));
            d0 += step;
            off += 128;
        }
        s[12] = d0.GetElement(0);
        return off;
    }

    // One block per step in Vector128 rows. Returns the bytes done.
    private static int Xor128(Span<uint> s, ReadOnlySpan<byte> src, Span<byte> dst)
    {
        Vector128<uint> a0 = Vector128.Create(s[0], s[1], s[2], s[3]);
        Vector128<uint> b0 = Vector128.Create(s[4], s[5], s[6], s[7]);
        Vector128<uint> c0 = Vector128.Create(s[8], s[9], s[10], s[11]);
        Vector128<uint> d0 = Vector128.Create(s[12], s[13], s[14], s[15]);
        int off = 0;
        while (src.Length - off >= 64)
        {
            Vector128<uint> a = a0, b = b0, c = c0, d = d0;
            for (int i = 0; i < 10; i++)
            {
                a += b;
                d = Rot(d ^ a, 16);
                c += d;
                b = Rot(b ^ c, 12);
                a += b;
                d = Rot(d ^ a, 8);
                c += d;
                b = Rot(b ^ c, 7);
                b = Vector128.Shuffle(b, Vector128.Create(1u, 2, 3, 0));
                c = Vector128.Shuffle(c, Vector128.Create(2u, 3, 0, 1));
                d = Vector128.Shuffle(d, Vector128.Create(3u, 0, 1, 2));
                a += b;
                d = Rot(d ^ a, 16);
                c += d;
                b = Rot(b ^ c, 12);
                a += b;
                d = Rot(d ^ a, 8);
                c += d;
                b = Rot(b ^ c, 7);
                b = Vector128.Shuffle(b, Vector128.Create(3u, 0, 1, 2));
                c = Vector128.Shuffle(c, Vector128.Create(2u, 3, 0, 1));
                d = Vector128.Shuffle(d, Vector128.Create(1u, 2, 3, 0));
            }
            (Vector128.Create(src.Slice(off, 16)) ^ (a + a0).AsByte()).CopyTo(dst.Slice(off, 16));
            (Vector128.Create(src.Slice(off + 16, 16)) ^ (b + b0).AsByte()).CopyTo(dst.Slice(off + 16, 16));
            (Vector128.Create(src.Slice(off + 32, 16)) ^ (c + c0).AsByte()).CopyTo(dst.Slice(off + 32, 16));
            (Vector128.Create(src.Slice(off + 48, 16)) ^ (d + d0).AsByte()).CopyTo(dst.Slice(off + 48, 16));
            d0 = d0.WithElement(0, d0.GetElement(0) + 1);
            off += 64;
        }
        s[12] = d0.GetElement(0);
        return off;
    }

    // Absorbs data zero-padded to a multiple of 16 bytes, as RFC 8439 does.
    private static void UpdatePadded(ref Poly1305 p, ReadOnlySpan<byte> data, Span<byte> pad)
    {
        int full = data.Length & ~15;
        p.Update(data[..full]);
        if (full != data.Length)
        {
            pad.Clear();
            data[full..].CopyTo(pad);
            p.Update(pad);
        }
    }

    private static void Tag(ReadOnlySpan<byte> polyKey, ReadOnlySpan<byte> ad, ReadOnlySpan<byte> ct, Span<byte> tag)
    {
        Poly1305 p = default;
        p.Init(polyKey);
        Span<byte> pad = stackalloc byte[16];
        UpdatePadded(ref p, ad, pad);
        UpdatePadded(ref p, ct, pad);
        Span<byte> lens = stackalloc byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(lens, (ulong)ad.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(lens[8..], (ulong)ct.Length);
        p.Update(lens);
        p.Final(tag);
    }

    // Poly1305 with Go's 64-bit limbs (sum_generic.go). Callers feed whole
    // 16-byte blocks except for the last Update before Final.
    private partial struct Poly1305
    {
        private ulong _h0, _h1, _h2;
        private ulong _r0, _r1;
        private ulong _s0, _s1;

        public void Init(ReadOnlySpan<byte> key)
        {
            _r0 = BinaryPrimitives.ReadUInt64LittleEndian(key) & 0x0FFFFFFC0FFFFFFFUL;
            _r1 = BinaryPrimitives.ReadUInt64LittleEndian(key[8..]) & 0x0FFFFFFC0FFFFFFCUL;
            _s0 = BinaryPrimitives.ReadUInt64LittleEndian(key[16..]);
            _s1 = BinaryPrimitives.ReadUInt64LittleEndian(key[24..]);
            _h0 = _h1 = _h2 = 0;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static ulong Add(ulong a, ulong b, ulong cin, out ulong cout)
        {
            // Unsigned compares become setb or adc, without branches.
            ulong s = a + b;
            ulong c1 = s < a ? 1UL : 0UL;
            ulong r = s + cin;
            cout = c1 | (r < s ? 1UL : 0UL);
            return r;
        }

        public void Update(ReadOnlySpan<byte> msg)
        {
            if (msg.Length >= Avx2Threshold && System.Runtime.Intrinsics.X86.Avx2.IsSupported && !ForceScalarForTest)
            {
                msg = msg[UpdateAvx2(msg)..];
            }
            ulong h0 = _h0, h1 = _h1, h2 = _h2;
            ulong r0 = _r0, r1 = _r1;
            while (msg.Length > 0)
            {
                ulong m0, m1, hibit;
                if (msg.Length >= 16)
                {
                    m0 = BinaryPrimitives.ReadUInt64LittleEndian(msg);
                    m1 = BinaryPrimitives.ReadUInt64LittleEndian(msg[8..]);
                    hibit = 1;
                    msg = msg[16..];
                }
                else
                {
                    Bytes16 pb = default;
                    Span<byte> buf = pb;
                    msg.CopyTo(buf);
                    buf[msg.Length] = 1;
                    m0 = BinaryPrimitives.ReadUInt64LittleEndian(buf);
                    m1 = BinaryPrimitives.ReadUInt64LittleEndian(buf[8..]);
                    hibit = 0;
                    msg = default;
                }
                h0 = Add(h0, m0, 0, out ulong c);
                h1 = Add(h1, m1, c, out c);
                h2 += c + hibit;
                MulR(ref h0, ref h1, ref h2, r0, r1);
            }
            _h0 = h0;
            _h1 = h1;
            _h2 = h2;
        }

        // h = h * r, partially reduced modulo 2^130 - 5 (Go: the multiply
        // and reduction of updateGeneric).
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void MulR(ref ulong h0, ref ulong h1, ref ulong h2, ulong r0, ulong r1)
        {
            ulong h0r0hi = Math.BigMul(h0, r0, out ulong h0r0lo);
            ulong h1r0hi = Math.BigMul(h1, r0, out ulong h1r0lo);
            ulong h2r0lo = h2 * r0;
            ulong h0r1hi = Math.BigMul(h0, r1, out ulong h0r1lo);
            ulong h1r1hi = Math.BigMul(h1, r1, out ulong h1r1lo);
            ulong h2r1lo = h2 * r1;

            // m1 = h1r0 + h0r1 and m2 = h2r0 + h1r1 cannot overflow 128 bits.
            ulong m1lo = Add(h1r0lo, h0r1lo, 0, out ulong c);
            ulong m1hi = h1r0hi + h0r1hi + c;
            ulong m2lo = Add(h2r0lo, h1r1lo, 0, out c);
            ulong m2hi = h1r1hi + c;
            ulong m3lo = h2r1lo;

            ulong t0 = h0r0lo;
            ulong t1 = Add(m1lo, h0r0hi, 0, out c);
            ulong t2 = Add(m2lo, m1hi, c, out c);
            ulong t3 = m3lo + m2hi + c;

            h0 = t0;
            h1 = t1;
            h2 = t2 & 3;
            ulong cclo = t2 & ~3UL, cchi = t3;
            h0 = Add(h0, cclo, 0, out c);
            h1 = Add(h1, cchi, c, out c);
            h2 += c;
            cclo = (cclo >> 2) | (cchi << 62);
            cchi >>= 2;
            h0 = Add(h0, cclo, 0, out c);
            h1 = Add(h1, cchi, c, out c);
            h2 += c;
        }

        public void Final(Span<byte> tag)
        {
            ulong h0 = _h0, h1 = _h1, h2 = _h2;
            // t = h - (2^130 - 5); keep h when the subtraction borrows.
            ulong t0 = h0 - 0xFFFFFFFFFFFFFFFBUL;
            ulong b = ((~h0 & 0xFFFFFFFFFFFFFFFBUL) | ((~h0 | 0xFFFFFFFFFFFFFFFBUL) & t0)) >> 63;
            ulong t1 = h1 - 0xFFFFFFFFFFFFFFFFUL - b;
            b = ((~h1 & 0xFFFFFFFFFFFFFFFFUL) | ((~h1 | 0xFFFFFFFFFFFFFFFFUL) & t1)) >> 63;
            ulong t2 = h2 - 3 - b;
            b = ((~h2 & 3) | ((~h2 | 3) & t2)) >> 63;
            ulong keep = ~(b - 1);
            h0 = (keep & h0) | (~keep & t0);
            h1 = (keep & h1) | (~keep & t1);
            h0 = Add(h0, _s0, 0, out ulong c);
            h1 = h1 + _s1 + c;
            BinaryPrimitives.WriteUInt64LittleEndian(tag, h0);
            BinaryPrimitives.WriteUInt64LittleEndian(tag[8..], h1);
            this = default;
        }
    }
}

/// <summary>
/// A transport-key AEAD (a keypair's send or receive cipher.AEAD) over the
/// managed ChaCha20-Poly1305. It is safe for concurrent use; Dispose zeroes
/// the key, after which Seal and Open fail.
/// </summary>
public sealed class TransportAead : IDisposable
{
    private readonly byte[] _key = new byte[ChaChaPoly.KeySize];
    private int _disposed;

    /// <summary>Copies key; the caller zeroes its copy.</summary>
    public TransportAead(ReadOnlySpan<byte> key) => key.CopyTo(_key);

    /// <summary>
    /// Encrypts plaintext into dst and appends the tag (Seal). dst may equal
    /// the plaintext buffer. Returns false after Dispose.
    /// </summary>
    public bool Seal(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> dst)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return false;
        }
        ChaChaPoly.Seal(_key, nonce, plaintext, default, dst);
        return true;
    }

    /// <summary>Authenticates and decrypts ciphertext into dst (Open); false on failure.</summary>
    public bool Open(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, Span<byte> dst)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return false;
        }
        return ChaChaPoly.Open(_key, nonce, ciphertext, default, dst);
    }

    /// <summary>Zeroes the key. The keypair's reference count makes this the last use.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            CryptographicOperations.ZeroMemory(_key);
        }
    }
}
