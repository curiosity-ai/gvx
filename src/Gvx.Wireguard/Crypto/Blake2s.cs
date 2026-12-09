// Port of golang.org/x/crypto/blake2s (blake2s.go, blake2s_generic.go):
// BLAKE2s (RFC 7693) with 32-byte and 16-byte digests and optional keys.

using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace Gvx.Wireguard.Crypto;

/// <summary>Eight 32-bit words inline.</summary>
[InlineArray(8)]
internal struct Words8
{
    private uint _e0;
}

/// <summary>Sixty-four bytes inline.</summary>
[InlineArray(64)]
internal struct Bytes64
{
    private byte _e0;
}

/// <summary>Thirty-two bytes inline.</summary>
[InlineArray(32)]
public struct Bytes32
{
    private byte _e0;
}

/// <summary>Sixteen bytes inline.</summary>
[InlineArray(16)]
public struct Bytes16
{
    private byte _e0;
}

/// <summary>
/// An incremental BLAKE2s state. It is a mutable struct: keep it in a local
/// or a non-readonly field. Final zeroes the state.
/// </summary>
public struct Blake2s
{
    /// <summary>The block size in bytes (BlockSize).</summary>
    public const int BlockSize = 64;

    /// <summary>The BLAKE2s-256 digest size (Size).</summary>
    public const int Size = 32;

    /// <summary>The BLAKE2s-128 digest size (Size128).</summary>
    public const int Size128 = 16;

    private static readonly uint[] IV =
    [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    private Words8 _h;
    private Bytes64 _buf;
    private int _n;
    private uint _t0;
    private uint _t1;
    private int _outLen;

    /// <summary>Starts a hash with outLen digest bytes and an optional key of at most 32 bytes.</summary>
    public void Init(int outLen, ReadOnlySpan<byte> key)
    {
        if (outLen < 1 || outLen > Size || key.Length > Size)
        {
            ThrowParams();
        }
        for (int i = 0; i < 8; i++)
        {
            _h[i] = IV[i];
        }
        _h[0] ^= (uint)outLen | ((uint)key.Length << 8) | 0x01010000;
        _outLen = outLen;
        _t0 = 0;
        _t1 = 0;
        _n = 0;
        if (key.Length > 0)
        {
            Span<byte> b = _buf;
            b.Clear();
            key.CopyTo(b);
            _n = BlockSize;
        }
    }

    /// <summary>Starts an unkeyed BLAKE2s-256 hash.</summary>
    public static Blake2s New256()
    {
        Blake2s s = default;
        s.Init(Size, default);
        return s;
    }

    /// <summary>Absorbs data.</summary>
    public void Update(ReadOnlySpan<byte> data)
    {
        Span<byte> buf = _buf;
        while (data.Length > 0)
        {
            if (_n == BlockSize)
            {
                Increment(BlockSize);
                Compress(ref _h, buf, _t0, _t1, false);
                _n = 0;
            }
            int take = Math.Min(BlockSize - _n, data.Length);
            data[..take].CopyTo(buf[_n..]);
            _n += take;
            data = data[take..];
        }
    }

    /// <summary>Writes the digest to output (length outLen) and zeroes the state.</summary>
    public void Final(Span<byte> output)
    {
        Span<byte> buf = _buf;
        Increment(_n);
        buf[_n..].Clear();
        Compress(ref _h, buf, _t0, _t1, true);
        Span<byte> full = stackalloc byte[Size];
        for (int i = 0; i < 8; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(full[(i * 4)..], _h[i]);
        }
        full[.._outLen].CopyTo(output);
        CryptographicOperations.ZeroMemory(full);
        Clear();
    }

    /// <summary>Zeroes the state.</summary>
    public void Clear()
    {
        CryptographicOperations.ZeroMemory(_buf);
        ((Span<uint>)_h).Clear();
        _n = 0;
        _t0 = 0;
        _t1 = 0;
    }

    /// <summary>Computes the unkeyed BLAKE2s-256 digest of data (Sum256).</summary>
    public static void Sum256(ReadOnlySpan<byte> data, Span<byte> output)
    {
        Blake2s s = default;
        s.Init(Size, default);
        s.Update(data);
        s.Final(output);
    }

    /// <summary>Computes the BLAKE2s digest of the concatenation a || b.</summary>
    public static void Hash2(Span<byte> output, ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        Blake2s s = default;
        s.Init(Size, default);
        s.Update(a);
        s.Update(b);
        s.Final(output);
    }

    /// <summary>Computes the keyed BLAKE2s-128 MAC of data (New128(key) then Sum).</summary>
    public static void Mac128(Span<byte> output, ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
    {
        Blake2s s = default;
        s.Init(Size128, key);
        s.Update(data);
        s.Final(output);
    }

    private void Increment(int n)
    {
        uint t0 = _t0 + (uint)n;
        if (t0 < _t0)
        {
            _t1++;
        }
        _t0 = t0;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowParams() => throw new ArgumentException("blake2s: invalid digest size or key length");

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void G(ref uint a, ref uint b, ref uint c, ref uint d, uint x, uint y)
    {
        a = a + b + x;
        d = BitOperations.RotateRight(d ^ a, 16);
        c += d;
        b = BitOperations.RotateRight(b ^ c, 12);
        a = a + b + y;
        d = BitOperations.RotateRight(d ^ a, 8);
        c += d;
        b = BitOperations.RotateRight(b ^ c, 7);
    }

    private static readonly byte[] Sigma =
    [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
        11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
        7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
        9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,
        2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
        12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,
        13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
        6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
        10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
    ];

    private static void Compress(ref Words8 h, ReadOnlySpan<byte> block, uint t0, uint t1, bool last)
    {
        Span<uint> m = stackalloc uint[16];
        for (int i = 0; i < 16; i++)
        {
            m[i] = BinaryPrimitives.ReadUInt32LittleEndian(block[(i * 4)..]);
        }
        uint v0 = h[0], v1 = h[1], v2 = h[2], v3 = h[3], v4 = h[4], v5 = h[5], v6 = h[6], v7 = h[7];
        uint v8 = IV[0], v9 = IV[1], v10 = IV[2], v11 = IV[3];
        uint v12 = IV[4] ^ t0, v13 = IV[5] ^ t1, v14 = last ? ~IV[6] : IV[6], v15 = IV[7];
        ReadOnlySpan<byte> sigma = Sigma;
        for (int r = 0; r < 10; r++)
        {
            ReadOnlySpan<byte> s = sigma.Slice(r * 16, 16);
            G(ref v0, ref v4, ref v8, ref v12, m[s[0]], m[s[1]]);
            G(ref v1, ref v5, ref v9, ref v13, m[s[2]], m[s[3]]);
            G(ref v2, ref v6, ref v10, ref v14, m[s[4]], m[s[5]]);
            G(ref v3, ref v7, ref v11, ref v15, m[s[6]], m[s[7]]);
            G(ref v0, ref v5, ref v10, ref v15, m[s[8]], m[s[9]]);
            G(ref v1, ref v6, ref v11, ref v12, m[s[10]], m[s[11]]);
            G(ref v2, ref v7, ref v8, ref v13, m[s[12]], m[s[13]]);
            G(ref v3, ref v4, ref v9, ref v14, m[s[14]], m[s[15]]);
        }
        h[0] ^= v0 ^ v8;
        h[1] ^= v1 ^ v9;
        h[2] ^= v2 ^ v10;
        h[3] ^= v3 ^ v11;
        h[4] ^= v4 ^ v12;
        h[5] ^= v5 ^ v13;
        h[6] ^= v6 ^ v14;
        h[7] ^= v7 ^ v15;
        m.Clear();
    }
}

/// <summary>HMAC over BLAKE2s-256 (crypto/hmac with blake2s.New256), as WireGuard uses it.</summary>
public static class HmacBlake2s
{
    /// <summary>Computes HMAC(key, in0 || in1) into sum (32 bytes).</summary>
    public static void Compute(Span<byte> sum, ReadOnlySpan<byte> key, ReadOnlySpan<byte> in0, ReadOnlySpan<byte> in1)
    {
        Span<byte> k = stackalloc byte[Blake2s.BlockSize];
        k.Clear();
        if (key.Length > Blake2s.BlockSize)
        {
            Blake2s.Sum256(key, k);
        }
        else
        {
            key.CopyTo(k);
        }
        Span<byte> pad = stackalloc byte[Blake2s.BlockSize];
        for (int i = 0; i < pad.Length; i++)
        {
            pad[i] = (byte)(k[i] ^ 0x36);
        }
        Span<byte> inner = stackalloc byte[Blake2s.Size];
        Blake2s s = default;
        s.Init(Blake2s.Size, default);
        s.Update(pad);
        s.Update(in0);
        s.Update(in1);
        s.Final(inner);
        for (int i = 0; i < pad.Length; i++)
        {
            pad[i] = (byte)(k[i] ^ 0x5c);
        }
        s.Init(Blake2s.Size, default);
        s.Update(pad);
        s.Update(inner);
        s.Final(sum);
        CryptographicOperations.ZeroMemory(k);
        CryptographicOperations.ZeroMemory(pad);
        CryptographicOperations.ZeroMemory(inner);
    }
}
