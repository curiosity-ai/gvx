// Port of golang.zx2c4.com/wireguard/device/noise-types.go,
// noise-helpers.go, keypair.go, and indextable.go.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Gvx.Wireguard.Crypto;
using ReplayFilter = Gvx.Wireguard.Replay.Filter;

namespace Gvx.Wireguard;

/// <summary>A Curve25519 private key (NoisePrivateKey).</summary>
public struct NoisePrivateKey
{
    /// <summary>The key bytes.</summary>
    public Bytes32 Bytes;

    /// <summary>Reports whether the key is all zeros, in constant time (IsZero).</summary>
    public readonly bool IsZero() => WgCrypto.IsZero(Bytes);

    /// <summary>Compares in constant time (Equals).</summary>
    public readonly bool KeyEquals(in NoisePrivateKey tar) => CryptographicOperations.FixedTimeEquals(Bytes, tar.Bytes);

    /// <summary>Clamps the scalar (clamp).</summary>
    public void Clamp()
    {
        Bytes[0] &= 248;
        Bytes[31] = (byte)((Bytes[31] & 127) | 64);
    }

    /// <summary>Loads exactly 64 hex digits and clamps (FromHex).</summary>
    public Exception? FromHex(string src)
    {
        Exception? err = WgCrypto.LoadExactHex(Bytes, src);
        Clamp();
        return err;
    }

    /// <summary>Loads hex and clamps unless the key is zero (FromMaybeZeroHex).</summary>
    public Exception? FromMaybeZeroHex(string src)
    {
        Exception? err = WgCrypto.LoadExactHex(Bytes, src);
        if (IsZero())
        {
            return err;
        }
        Clamp();
        return err;
    }

    /// <summary>Returns the public key (publicKey).</summary>
    public readonly NoisePublicKey PublicKey()
    {
        NoisePublicKey pk = default;
        X25519.ScalarBaseMult(pk.Bytes, Bytes);
        return pk;
    }

    /// <summary>
    /// Computes the shared secret with pk (sharedSecret); false (with ss
    /// zero) for a low-order point (errInvalidPublicKey).
    /// </summary>
    public readonly bool SharedSecret(in NoisePublicKey pk, Span<byte> ss)
    {
        X25519.ScalarMult(ss, Bytes, pk.Bytes);
        return !WgCrypto.IsZero(ss);
    }

    /// <summary>Zeroes the key.</summary>
    public void Clear() => CryptographicOperations.ZeroMemory(Bytes);
}

/// <summary>A Curve25519 public key (NoisePublicKey).</summary>
public struct NoisePublicKey : IEquatable<NoisePublicKey>
{
    /// <summary>The key bytes.</summary>
    public Bytes32 Bytes;

    /// <summary>Copies a 32-byte key.</summary>
    public static NoisePublicKey From(ReadOnlySpan<byte> b)
    {
        NoisePublicKey k = default;
        b[..32].CopyTo(k.Bytes);
        return k;
    }

    /// <summary>Reports whether the key is all zeros (IsZero).</summary>
    public readonly bool IsZero() => WgCrypto.IsZero(Bytes);

    /// <summary>Compares in constant time (Equals).</summary>
    public readonly bool KeyEquals(in NoisePublicKey tar) => CryptographicOperations.FixedTimeEquals(Bytes, tar.Bytes);

    /// <summary>Loads exactly 64 hex digits (FromHex).</summary>
    public Exception? FromHex(string src) => WgCrypto.LoadExactHex(Bytes, src);

    /// <summary>Map equality (Go ==).</summary>
    public readonly bool Equals(NoisePublicKey other) => ((ReadOnlySpan<byte>)Bytes).SequenceEqual(other.Bytes);

    /// <inheritdoc/>
    public override readonly bool Equals(object? obj) => obj is NoisePublicKey k && Equals(k);

    /// <inheritdoc/>
    public override readonly int GetHashCode()
    {
        ReadOnlySpan<byte> b = Bytes;
        return HashCode.Combine(BinaryPrimitives.ReadInt64LittleEndian(b), BinaryPrimitives.ReadInt64LittleEndian(b[8..]),
            BinaryPrimitives.ReadInt64LittleEndian(b[16..]), BinaryPrimitives.ReadInt64LittleEndian(b[24..]));
    }
}

/// <summary>A preshared key (NoisePresharedKey).</summary>
public struct NoisePresharedKey
{
    /// <summary>The key bytes.</summary>
    public Bytes32 Bytes;

    /// <summary>Loads exactly 64 hex digits (FromHex).</summary>
    public Exception? FromHex(string src) => WgCrypto.LoadExactHex(Bytes, src);
}

/// <summary>The helpers of noise-helpers.go.</summary>
public static class WgCrypto
{
    /// <summary>Reports whether every byte is zero, in constant time (isZero).</summary>
    public static bool IsZero(ReadOnlySpan<byte> val)
    {
        int acc = 0;
        foreach (byte b in val)
        {
            acc |= b;
        }
        return acc == 0;
    }

    /// <summary>The HMAC-BLAKE2s of in0 (HMAC1).</summary>
    public static void HMAC1(Span<byte> sum, ReadOnlySpan<byte> key, ReadOnlySpan<byte> in0) => HmacBlake2s.Compute(sum, key, in0, default);

    /// <summary>The HMAC-BLAKE2s of in0 || in1 (HMAC2).</summary>
    public static void HMAC2(Span<byte> sum, ReadOnlySpan<byte> key, ReadOnlySpan<byte> in0, ReadOnlySpan<byte> in1) => HmacBlake2s.Compute(sum, key, in0, in1);

    private static ReadOnlySpan<byte> One => [0x1];

    private static ReadOnlySpan<byte> Two => [0x2];

    private static ReadOnlySpan<byte> Three => [0x3];

    /// <summary>HKDF with one output (KDF1). t0 may alias key.</summary>
    public static void KDF1(Span<byte> t0, ReadOnlySpan<byte> key, ReadOnlySpan<byte> input)
    {
        Span<byte> prk = stackalloc byte[Blake2s.Size];
        HMAC1(prk, key, input);
        HMAC1(t0, prk, One);
        CryptographicOperations.ZeroMemory(prk);
    }

    /// <summary>HKDF with two outputs (KDF2). Outputs may alias key.</summary>
    public static void KDF2(Span<byte> t0, Span<byte> t1, ReadOnlySpan<byte> key, ReadOnlySpan<byte> input)
    {
        Span<byte> prk = stackalloc byte[Blake2s.Size];
        HMAC1(prk, key, input);
        HMAC1(t0, prk, One);
        HMAC2(t1, prk, t0, Two);
        CryptographicOperations.ZeroMemory(prk);
    }

    /// <summary>HKDF with three outputs (KDF3). Outputs may alias key.</summary>
    public static void KDF3(Span<byte> t0, Span<byte> t1, Span<byte> t2, ReadOnlySpan<byte> key, ReadOnlySpan<byte> input)
    {
        Span<byte> prk = stackalloc byte[Blake2s.Size];
        HMAC1(prk, key, input);
        HMAC1(t0, prk, One);
        HMAC2(t1, prk, t0, Two);
        HMAC2(t2, prk, t1, Three);
        CryptographicOperations.ZeroMemory(prk);
    }

    /// <summary>Decodes exactly dst.Length bytes of hex (loadExactHex), with Go's errors.</summary>
    public static Exception? LoadExactHex(Span<byte> dst, string text)
    {
        // hex.DecodeString works on the UTF-8 bytes; an odd length is
        // ErrLength unless an invalid byte comes first.
        byte[] src = System.Text.Encoding.UTF8.GetBytes(text);
        int n = src.Length / 2;
        byte[] tmp = new byte[n];
        try
        {
            for (int i = 0; i < n; i++)
            {
                int hi = FromHexChar(src[2 * i]);
                int lo = FromHexChar(src[(2 * i) + 1]);
                if (hi < 0)
                {
                    return InvalidByte(src[2 * i]);
                }
                if (lo < 0)
                {
                    return InvalidByte(src[(2 * i) + 1]);
                }
                tmp[i] = (byte)((hi << 4) | lo);
            }
            if (src.Length % 2 == 1)
            {
                if (FromHexChar(src[^1]) < 0)
                {
                    return InvalidByte(src[^1]);
                }
                return new FormatException("encoding/hex: odd length hex string");
            }
            if (n != dst.Length)
            {
                return new FormatException("hex string does not fit the slice");
            }
            tmp.CopyTo(dst);
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tmp);
            CryptographicOperations.ZeroMemory(src);
        }
    }

    // InvalidByteError's %#U text.
    private static Exception InvalidByte(byte b)
    {
        bool printable = (b >= 0x20 && b < 0x7f) || (b >= 0xa1 && b != 0xad);
        string text = printable ? $"U+{b:X4} '{(char)b}'" : $"U+{b:X4}";
        return new FormatException($"encoding/hex: invalid byte: {text}");
    }

    private static int FromHexChar(byte c) => c switch
    {
        >= (byte)'0' and <= (byte)'9' => c - '0',
        >= (byte)'a' and <= (byte)'f' => c - 'a' + 10,
        >= (byte)'A' and <= (byte)'F' => c - 'A' + 10,
        _ => -1,
    };
}

/// <summary>
/// A transport session (Keypair). The keypair counts references: the peer's
/// keypairs slots hold one, and each queued packet that uses it holds one.
/// DeleteKeypair drops the slot reference; the last release zeroes and frees
/// both keys.
/// </summary>
public sealed class Keypair
{
    internal long SendNonce;
    internal readonly TransportAead Send;
    internal readonly TransportAead Receive;
    internal readonly ReplayFilter ReplayFilter = new();
    internal readonly bool IsInitiator;
    internal readonly long Created;
    internal readonly uint LocalIndex;
    internal readonly uint RemoteIndex;
    private int _refs = 1;
    private int _retired;

    internal Keypair(ReadOnlySpan<byte> sendKey, ReadOnlySpan<byte> recvKey, bool isInitiator, long created, uint localIndex, uint remoteIndex)
    {
        Send = new TransportAead(sendKey);
        Receive = new TransportAead(recvKey);
        IsInitiator = isInitiator;
        Created = created;
        LocalIndex = localIndex;
        RemoteIndex = remoteIndex;
    }

    internal ulong LoadSendNonce() => (ulong)Volatile.Read(ref SendNonce);

    internal void StoreSendNonce(ulong v) => Volatile.Write(ref SendNonce, (long)v);

    /// <summary>sendNonce.Add(1) - 1.</summary>
    internal ulong NextSendNonce() => (ulong)Interlocked.Increment(ref SendNonce) - 1;

    /// <summary>Takes a reference; false once the keys are freed.</summary>
    internal bool TryAcquire()
    {
        int r = Volatile.Read(ref _refs);
        while (r > 0)
        {
            int seen = Interlocked.CompareExchange(ref _refs, r + 1, r);
            if (seen == r)
            {
                return true;
            }
            r = seen;
        }
        return false;
    }

    /// <summary>Drops a reference; the last one frees the keys.</summary>
    internal void Release()
    {
        if (Interlocked.Decrement(ref _refs) == 0)
        {
            Send.Dispose();
            Receive.Dispose();
        }
    }

    /// <summary>Drops the slot reference once.</summary>
    internal void Retire()
    {
        if (Interlocked.Exchange(ref _retired, 1) == 0)
        {
            Release();
        }
    }
}

/// <summary>The current, previous, and next keypairs of a peer (Keypairs).</summary>
public sealed class Keypairs
{
    internal Gvx.Sync.RWMutex Mu;
    internal Keypair? CurrentKp;
    internal Keypair? Previous;
    internal Keypair? NextKp;

    /// <summary>Returns the current keypair (Current).</summary>
    public Keypair? Current()
    {
        Mu.RLock();
        Keypair? k = CurrentKp;
        Mu.RUnlock();
        return k;
    }

    internal Keypair? LoadNext() => Volatile.Read(ref NextKp);

    internal void StoreNext(Keypair? k) => Volatile.Write(ref NextKp, k);
}

/// <summary>An entry of the index table (IndexTableEntry).</summary>
internal readonly record struct IndexTableEntry(Peer? Peer, Handshake? Handshake, Keypair? Keypair);

/// <summary>The receiver index table (IndexTable).</summary>
internal sealed class IndexTable
{
    private Gvx.Sync.RWMutex _mu;
    private readonly Dictionary<uint, IndexTableEntry> _table = [];
    private readonly IRandom _rand;

    public IndexTable(IRandom rand) => _rand = rand;

    public void Delete(uint index)
    {
        _mu.Lock();
        _table.Remove(index);
        _mu.Unlock();
    }

    public void SwapIndexForKeypair(uint index, Keypair keypair)
    {
        _mu.Lock();
        if (_table.TryGetValue(index, out IndexTableEntry entry))
        {
            _table[index] = new IndexTableEntry(entry.Peer, null, keypair);
        }
        _mu.Unlock();
    }

    public uint NewIndexForHandshake(Peer peer, Handshake handshake)
    {
        Span<byte> b = stackalloc byte[4];
        while (true)
        {
            _rand.Read(b);
            uint index = BinaryPrimitives.ReadUInt32LittleEndian(b);
            _mu.RLock();
            bool ok = _table.ContainsKey(index);
            _mu.RUnlock();
            if (ok)
            {
                continue;
            }
            _mu.Lock();
            if (_table.ContainsKey(index))
            {
                _mu.Unlock();
                continue;
            }
            _table[index] = new IndexTableEntry(peer, handshake, null);
            _mu.Unlock();
            return index;
        }
    }

    public IndexTableEntry Lookup(uint id)
    {
        _mu.RLock();
        _table.TryGetValue(id, out IndexTableEntry e);
        _mu.RUnlock();
        return e;
    }
}

/// <summary>A source of random bytes (crypto/rand.Reader).</summary>
public interface IRandom
{
    /// <summary>Fills b.</summary>
    void Read(Span<byte> b);
}

/// <summary>The system CSPRNG.</summary>
public sealed class SystemRandom : IRandom
{
    /// <summary>The shared instance.</summary>
    public static readonly SystemRandom Instance = new();

    /// <inheritdoc/>
    public void Read(Span<byte> b) => RandomNumberGenerator.Fill(b);
}
