// Port of golang.org/x/crypto/chacha20poly1305 (chacha20poly1305.go,
// chacha20poly1305_generic.go, xchacha20poly1305.go), golang.org/x/crypto/
// chacha20 (chacha_generic.go, xor.go, HChaCha20), and golang.org/x/crypto/
// internal/poly1305 (sum_generic.go). RFC 8439 and draft-irtf-cfrg-xchacha.
//
// This managed AEAD serves the handshake and cookie messages, whose keys are
// used once, and the transport when the platform lacks a native
// ChaCha20Poly1305 (see TransportAead). Poly1305 uses 26-bit limbs and runs in
// constant time; the tag check uses CryptographicOperations.FixedTimeEquals.

using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace Gvx.Wireguard.Crypto;

/// <summary>The ChaCha20-Poly1305 AEAD in managed code.</summary>
public static class ChaChaPoly
{
    /// <summary>The key size (KeySize).</summary>
    public const int KeySize = 32;

    /// <summary>The nonce size (NonceSize).</summary>
    public const int NonceSize = 12;

    /// <summary>The XChaCha20-Poly1305 nonce size (NonceSizeX).</summary>
    public const int NonceSizeX = 24;

    /// <summary>The tag size (Overhead, poly1305.TagSize).</summary>
    public const int TagSize = 16;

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
        Span<byte> polyKey = stackalloc byte[64];
        Block(state, polyKey);
        state[12] = 1;
        XorStream(state, plaintext, dst[..plaintext.Length]);
        Tag(polyKey[..32], ad, dst[..plaintext.Length], dst.Slice(plaintext.Length, TagSize));
        CryptographicOperations.ZeroMemory(polyKey);
        state.Clear();
    }

    /// <summary>
    /// Authenticates ciphertext (with its tag) and decrypts it into
    /// dst[..ciphertext.Length-16] (Open). Returns false on a bad tag, with dst
    /// left untouched.
    /// </summary>
    public static bool Open(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> ad, Span<byte> dst)
    {
        if (key.Length != KeySize || nonce.Length != NonceSize || ciphertext.Length < TagSize || dst.Length < ciphertext.Length - TagSize)
        {
            if (ciphertext.Length < TagSize)
            {
                return false;
            }
            ThrowArgs();
        }
        int n = ciphertext.Length - TagSize;
        Span<uint> state = stackalloc uint[16];
        Init(state, key, nonce);
        Span<byte> polyKey = stackalloc byte[64];
        Block(state, polyKey);
        Span<byte> tag = stackalloc byte[TagSize];
        Tag(polyKey[..32], ad, ciphertext[..n], tag);
        CryptographicOperations.ZeroMemory(polyKey);
        bool ok = CryptographicOperations.FixedTimeEquals(tag, ciphertext[n..]);
        if (ok)
        {
            state[12] = 1;
            XorStream(state, ciphertext[..n], dst[..n]);
        }
        state.Clear();
        return ok;
    }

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
    private static void Block(ReadOnlySpan<uint> s, Span<byte> output)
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

    private static void XorStream(Span<uint> s, ReadOnlySpan<byte> src, Span<byte> dst)
    {
        Span<byte> ks = stackalloc byte[64];
        int off = 0;
        while (off < src.Length)
        {
            Block(s, ks);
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

    private static void Tag(ReadOnlySpan<byte> polyKey, ReadOnlySpan<byte> ad, ReadOnlySpan<byte> ct, Span<byte> tag)
    {
        Poly1305 p = default;
        p.Init(polyKey);
        p.Update(ad);
        p.PadTo16(ad.Length);
        p.Update(ct);
        p.PadTo16(ct.Length);
        Span<byte> lens = stackalloc byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(lens, (ulong)ad.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(lens[8..], (ulong)ct.Length);
        p.Update(lens);
        p.Final(tag);
    }

    // Poly1305 with 26-bit limbs (poly1305-donna-32).
    private struct Poly1305
    {
        private uint _r0, _r1, _r2, _r3, _r4;
        private uint _s1, _s2, _s3, _s4;
        private uint _h0, _h1, _h2, _h3, _h4;
        private uint _p0, _p1, _p2, _p3;
        private Bytes16 _buf;
        private int _n;

        public void Init(ReadOnlySpan<byte> key)
        {
            _r0 = BinaryPrimitives.ReadUInt32LittleEndian(key) & 0x3ffffff;
            _r1 = (BinaryPrimitives.ReadUInt32LittleEndian(key[3..]) >> 2) & 0x3ffff03;
            _r2 = (BinaryPrimitives.ReadUInt32LittleEndian(key[6..]) >> 4) & 0x3ffc0ff;
            _r3 = (BinaryPrimitives.ReadUInt32LittleEndian(key[9..]) >> 6) & 0x3f03fff;
            _r4 = (BinaryPrimitives.ReadUInt32LittleEndian(key[12..]) >> 8) & 0x00fffff;
            _s1 = _r1 * 5;
            _s2 = _r2 * 5;
            _s3 = _r3 * 5;
            _s4 = _r4 * 5;
            _h0 = _h1 = _h2 = _h3 = _h4 = 0;
            _p0 = BinaryPrimitives.ReadUInt32LittleEndian(key[16..]);
            _p1 = BinaryPrimitives.ReadUInt32LittleEndian(key[20..]);
            _p2 = BinaryPrimitives.ReadUInt32LittleEndian(key[24..]);
            _p3 = BinaryPrimitives.ReadUInt32LittleEndian(key[28..]);
            _n = 0;
        }

        public void PadTo16(int len)
        {
            int rem = len & 15;
            if (rem != 0)
            {
                Span<byte> zeros = stackalloc byte[16];
                zeros.Clear();
                Update(zeros[..(16 - rem)]);
            }
        }

        public void Update(ReadOnlySpan<byte> m)
        {
            Span<byte> buf = _buf;
            if (_n > 0)
            {
                int take = Math.Min(16 - _n, m.Length);
                m[..take].CopyTo(buf[_n..]);
                _n += take;
                m = m[take..];
                if (_n < 16)
                {
                    return;
                }
                Blocks(buf, 1u << 24);
                _n = 0;
            }
            while (m.Length >= 16)
            {
                Blocks(m[..16], 1u << 24);
                m = m[16..];
            }
            if (m.Length > 0)
            {
                m.CopyTo(buf);
                _n = m.Length;
            }
        }

        private void Blocks(ReadOnlySpan<byte> m, uint hibit)
        {
            uint r0 = _r0, r1 = _r1, r2 = _r2, r3 = _r3, r4 = _r4;
            uint s1 = _s1, s2 = _s2, s3 = _s3, s4 = _s4;
            uint h0 = _h0, h1 = _h1, h2 = _h2, h3 = _h3, h4 = _h4;

            h0 += BinaryPrimitives.ReadUInt32LittleEndian(m) & 0x3ffffff;
            h1 += (BinaryPrimitives.ReadUInt32LittleEndian(m[3..]) >> 2) & 0x3ffffff;
            h2 += (BinaryPrimitives.ReadUInt32LittleEndian(m[6..]) >> 4) & 0x3ffffff;
            h3 += (BinaryPrimitives.ReadUInt32LittleEndian(m[9..]) >> 6) & 0x3ffffff;
            h4 += (BinaryPrimitives.ReadUInt32LittleEndian(m[12..]) >> 8) | hibit;

            ulong d0 = ((ulong)h0 * r0) + ((ulong)h1 * s4) + ((ulong)h2 * s3) + ((ulong)h3 * s2) + ((ulong)h4 * s1);
            ulong d1 = ((ulong)h0 * r1) + ((ulong)h1 * r0) + ((ulong)h2 * s4) + ((ulong)h3 * s3) + ((ulong)h4 * s2);
            ulong d2 = ((ulong)h0 * r2) + ((ulong)h1 * r1) + ((ulong)h2 * r0) + ((ulong)h3 * s4) + ((ulong)h4 * s3);
            ulong d3 = ((ulong)h0 * r3) + ((ulong)h1 * r2) + ((ulong)h2 * r1) + ((ulong)h3 * r0) + ((ulong)h4 * s4);
            ulong d4 = ((ulong)h0 * r4) + ((ulong)h1 * r3) + ((ulong)h2 * r2) + ((ulong)h3 * r1) + ((ulong)h4 * r0);

            uint c = (uint)(d0 >> 26);
            h0 = (uint)d0 & 0x3ffffff;
            d1 += c;
            c = (uint)(d1 >> 26);
            h1 = (uint)d1 & 0x3ffffff;
            d2 += c;
            c = (uint)(d2 >> 26);
            h2 = (uint)d2 & 0x3ffffff;
            d3 += c;
            c = (uint)(d3 >> 26);
            h3 = (uint)d3 & 0x3ffffff;
            d4 += c;
            c = (uint)(d4 >> 26);
            h4 = (uint)d4 & 0x3ffffff;
            h0 += c * 5;
            c = h0 >> 26;
            h0 &= 0x3ffffff;
            h1 += c;

            _h0 = h0;
            _h1 = h1;
            _h2 = h2;
            _h3 = h3;
            _h4 = h4;
        }

        public void Final(Span<byte> tag)
        {
            if (_n > 0)
            {
                Span<byte> buf = _buf;
                buf[_n] = 1;
                buf[(_n + 1)..].Clear();
                Blocks(buf, 0);
                _n = 0;
            }
            uint h0 = _h0, h1 = _h1, h2 = _h2, h3 = _h3, h4 = _h4;
            uint c = h1 >> 26;
            h1 &= 0x3ffffff;
            h2 += c;
            c = h2 >> 26;
            h2 &= 0x3ffffff;
            h3 += c;
            c = h3 >> 26;
            h3 &= 0x3ffffff;
            h4 += c;
            c = h4 >> 26;
            h4 &= 0x3ffffff;
            h0 += c * 5;
            c = h0 >> 26;
            h0 &= 0x3ffffff;
            h1 += c;

            uint g0 = h0 + 5;
            c = g0 >> 26;
            g0 &= 0x3ffffff;
            uint g1 = h1 + c;
            c = g1 >> 26;
            g1 &= 0x3ffffff;
            uint g2 = h2 + c;
            c = g2 >> 26;
            g2 &= 0x3ffffff;
            uint g3 = h3 + c;
            c = g3 >> 26;
            g3 &= 0x3ffffff;
            uint g4 = h4 + c - (1u << 26);

            uint mask = (g4 >> 31) - 1;
            g0 &= mask;
            g1 &= mask;
            g2 &= mask;
            g3 &= mask;
            g4 &= mask;
            mask = ~mask;
            h0 = (h0 & mask) | g0;
            h1 = (h1 & mask) | g1;
            h2 = (h2 & mask) | g2;
            h3 = (h3 & mask) | g3;
            h4 = (h4 & mask) | g4;

            h0 = h0 | (h1 << 26);
            h1 = (h1 >> 6) | (h2 << 20);
            h2 = (h2 >> 12) | (h3 << 14);
            h3 = (h3 >> 18) | (h4 << 8);

            ulong f = (ulong)h0 + _p0;
            h0 = (uint)f;
            f = (ulong)h1 + _p1 + (f >> 32);
            h1 = (uint)f;
            f = (ulong)h2 + _p2 + (f >> 32);
            h2 = (uint)f;
            f = (ulong)h3 + _p3 + (f >> 32);
            h3 = (uint)f;

            BinaryPrimitives.WriteUInt32LittleEndian(tag, h0);
            BinaryPrimitives.WriteUInt32LittleEndian(tag[4..], h1);
            BinaryPrimitives.WriteUInt32LittleEndian(tag[8..], h2);
            BinaryPrimitives.WriteUInt32LittleEndian(tag[12..], h3);
            this = default;
        }
    }
}

/// <summary>
/// A transport-key AEAD (a keypair's send or receive cipher.AEAD). It uses
/// the platform's ChaCha20Poly1305 when supported and the managed one
/// otherwise. The platform object is not thread-safe, so each caller rents an
/// instance; Dispose zeroes the key and frees every idle instance.
/// </summary>
public sealed class TransportAead : IDisposable
{
    private const int Slots = 8;

    // UseNative is false on platforms without ChaCha20Poly1305; tests force
    // the managed path through ForceManagedForTest.
    private static readonly bool NativeSupported = ChaCha20Poly1305.IsSupported;

    internal static bool ForceManagedForTest;

    private readonly byte[] _key = new byte[ChaChaPoly.KeySize];
    private readonly ChaCha20Poly1305?[] _slots = new ChaCha20Poly1305?[Slots];
    private readonly bool _native;
    private int _disposed;

    /// <summary>Copies key; the caller zeroes its copy.</summary>
    public TransportAead(ReadOnlySpan<byte> key)
    {
        key.CopyTo(_key);
        _native = NativeSupported && !ForceManagedForTest;
    }

    /// <summary>Whether the platform AEAD serves this key.</summary>
    public bool IsNative => _native;

    /// <summary>
    /// Encrypts plaintext into dst and appends the tag (Seal). dst may equal
    /// the plaintext buffer. Returns false after Dispose.
    /// </summary>
    public bool Seal(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> dst)
    {
        if (!_native)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return false;
            }
            ChaChaPoly.Seal(_key, nonce, plaintext, default, dst);
            return true;
        }
        ChaCha20Poly1305? c = Rent();
        if (c is null)
        {
            return false;
        }
        c.Encrypt(nonce, plaintext, dst[..plaintext.Length], dst.Slice(plaintext.Length, ChaChaPoly.TagSize));
        Return(c);
        return true;
    }

    /// <summary>Authenticates and decrypts ciphertext into dst (Open); false on failure.</summary>
    public bool Open(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, Span<byte> dst)
    {
        if (ciphertext.Length < ChaChaPoly.TagSize)
        {
            return false;
        }
        if (!_native)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return false;
            }
            return ChaChaPoly.Open(_key, nonce, ciphertext, default, dst);
        }
        ChaCha20Poly1305? c = Rent();
        if (c is null)
        {
            return false;
        }
        int n = ciphertext.Length - ChaChaPoly.TagSize;
        bool ok = true;
        try
        {
            c.Decrypt(nonce, ciphertext[..n], ciphertext[n..], dst[..n]);
        }
        catch (AuthenticationTagMismatchException)
        {
            ok = false;
        }
        Return(c);
        return ok;
    }

    private ChaCha20Poly1305? Rent()
    {
        for (int i = 0; i < Slots; i++)
        {
            ChaCha20Poly1305? c = Interlocked.Exchange(ref _slots[i], null);
            if (c is not null)
            {
                return c;
            }
        }
        return Create();
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private ChaCha20Poly1305? Create()
    {
        lock (_key)
        {
            if (_disposed != 0)
            {
                return null;
            }
            return new ChaCha20Poly1305(_key);
        }
    }

    private void Return(ChaCha20Poly1305 c)
    {
        if (Volatile.Read(ref _disposed) == 0)
        {
            for (int i = 0; i < Slots; i++)
            {
                if (Interlocked.CompareExchange(ref _slots[i], c, null) is null)
                {
                    if (Volatile.Read(ref _disposed) == 0 || Interlocked.Exchange(ref _slots[i], null) is null)
                    {
                        return;
                    }
                    break;
                }
            }
        }
        c.Dispose();
    }

    /// <summary>Zeroes the key and frees idle instances; rented ones are freed on return.</summary>
    public void Dispose()
    {
        lock (_key)
        {
            if (_disposed != 0)
            {
                return;
            }
            Volatile.Write(ref _disposed, 1);
            CryptographicOperations.ZeroMemory(_key);
        }
        for (int i = 0; i < Slots; i++)
        {
            Interlocked.Exchange(ref _slots[i], null)?.Dispose();
        }
    }
}
