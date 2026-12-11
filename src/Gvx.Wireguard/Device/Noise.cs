// Port of golang.zx2c4.com/wireguard/device/noise-protocol.go and cookie.go.
//
// Messages are built and parsed in place: CreateMessage* write the wire
// bytes that Go's marshal produces, and ConsumeMessage* read the fields that
// Go's unmarshal copies out.

using System.Buffers.Binary;
using System.Security.Cryptography;
using Gvx.Wireguard.Crypto;
using Gvx.Wireguard.Tai64n;
using Timestamp = Gvx.Wireguard.Tai64n.Timestamp;

namespace Gvx.Wireguard;

/// <summary>The handshake states (handshakeState).</summary>
public enum HandshakeState
{
    /// <summary>handshakeZeroed.</summary>
    Zeroed,

    /// <summary>handshakeInitiationCreated.</summary>
    InitiationCreated,

    /// <summary>handshakeInitiationConsumed.</summary>
    InitiationConsumed,

    /// <summary>handshakeResponseCreated.</summary>
    ResponseCreated,

    /// <summary>handshakeResponseConsumed.</summary>
    ResponseConsumed,
}

/// <summary>The message constants of noise-protocol.go.</summary>
public static class Noise
{
    /// <summary>NoiseConstruction.</summary>
    public const string NoiseConstruction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";

    /// <summary>WGIdentifier.</summary>
    public const string WGIdentifier = "WireGuard v1 zx2c4 Jason@zx2c4.com";

    /// <summary>WGLabelMAC1.</summary>
    public const string WGLabelMAC1 = "mac1----";

    /// <summary>WGLabelCookie.</summary>
    public const string WGLabelCookie = "cookie--";

    /// <summary>MessageInitiationType.</summary>
    public const uint MessageInitiationType = 1;

    /// <summary>MessageResponseType.</summary>
    public const uint MessageResponseType = 2;

    /// <summary>MessageCookieReplyType.</summary>
    public const uint MessageCookieReplyType = 3;

    /// <summary>MessageTransportType.</summary>
    public const uint MessageTransportType = 4;

    /// <summary>MessageInitiationSize.</summary>
    public const int MessageInitiationSize = 148;

    /// <summary>MessageResponseSize.</summary>
    public const int MessageResponseSize = 92;

    /// <summary>MessageCookieReplySize.</summary>
    public const int MessageCookieReplySize = 64;

    /// <summary>MessageTransportHeaderSize.</summary>
    public const int MessageTransportHeaderSize = 16;

    /// <summary>MessageTransportSize.</summary>
    public const int MessageTransportSize = MessageTransportHeaderSize + ChaChaPoly.TagSize;

    /// <summary>MessageKeepaliveSize.</summary>
    public const int MessageKeepaliveSize = MessageTransportSize;

    /// <summary>MessageHandshakeSize.</summary>
    public const int MessageHandshakeSize = MessageInitiationSize;

    /// <summary>MessageTransportOffsetReceiver.</summary>
    public const int MessageTransportOffsetReceiver = 4;

    /// <summary>MessageTransportOffsetCounter.</summary>
    public const int MessageTransportOffsetCounter = 8;

    /// <summary>MessageTransportOffsetContent.</summary>
    public const int MessageTransportOffsetContent = 16;

    // Field offsets of the initiation and response messages.
    internal const int InitEphemeral = 8;
    internal const int InitStatic = 40;
    internal const int InitTimestamp = 88;
    internal const int RespEphemeral = 12;
    internal const int RespEmpty = 44;

    /// <summary>InitialChainKey.</summary>
    public static readonly byte[] InitialChainKey = new byte[Blake2s.Size];

    /// <summary>InitialHash.</summary>
    public static readonly byte[] InitialHash = new byte[Blake2s.Size];

    /// <summary>ZeroNonce.</summary>
    internal static readonly byte[] ZeroNonce = new byte[ChaChaPoly.NonceSize];

    static Noise()
    {
        Blake2s.Sum256("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"u8, InitialChainKey);
        Blake2s.Hash2(InitialHash, InitialChainKey, "WireGuard v1 zx2c4 Jason@zx2c4.com"u8);
    }

    /// <summary>mixKey: dst = KDF1(c, data).</summary>
    internal static void MixKey(Span<byte> dst, ReadOnlySpan<byte> c, ReadOnlySpan<byte> data) => WgCrypto.KDF1(dst, c, data);

    /// <summary>mixHash: dst = BLAKE2s(h || data).</summary>
    internal static void MixHash(Span<byte> dst, ReadOnlySpan<byte> h, ReadOnlySpan<byte> data) => Blake2s.Hash2(dst, h, data);

    /// <summary>The text of a handshake state (String).</summary>
    public static string StateString(HandshakeState hs) => hs switch
    {
        HandshakeState.Zeroed => "handshakeZeroed",
        HandshakeState.InitiationCreated => "handshakeInitiationCreated",
        HandshakeState.InitiationConsumed => "handshakeInitiationConsumed",
        HandshakeState.ResponseCreated => "handshakeResponseCreated",
        HandshakeState.ResponseConsumed => "handshakeResponseConsumed",
        _ => $"Handshake(UNKNOWN:{(int)hs})",
    };
}

/// <summary>The per-peer Noise handshake state (Handshake).</summary>
public sealed class Handshake
{
    internal HandshakeState State;
    internal Gvx.Sync.RWMutex Mutex;
    internal readonly byte[] Hash = new byte[Blake2s.Size];
    internal readonly byte[] ChainKey = new byte[Blake2s.Size];
    internal NoisePresharedKey PresharedKey;
    internal NoisePrivateKey LocalEphemeral;
    internal uint LocalIndex;
    internal uint RemoteIndex;
    internal NoisePublicKey RemoteStatic;
    internal NoisePublicKey RemoteEphemeral;
    internal readonly byte[] PrecomputedStaticStatic = new byte[X25519.Size];
    internal Timestamp LastTimestamp;
    internal long LastInitiationConsumption = WgTime.Zero;
    internal long LastSentHandshake = WgTime.Zero;

    /// <summary>Zeroes the ephemeral state (Clear).</summary>
    internal void Clear()
    {
        LocalEphemeral.Clear();
        CryptographicOperations.ZeroMemory(RemoteEphemeral.Bytes);
        CryptographicOperations.ZeroMemory(ChainKey);
        CryptographicOperations.ZeroMemory(Hash);
        LocalIndex = 0;
        State = HandshakeState.Zeroed;
    }

    internal void MixHash(ReadOnlySpan<byte> data) => Noise.MixHash(Hash, Hash, data);

    internal void MixKey(ReadOnlySpan<byte> data) => Noise.MixKey(ChainKey, ChainKey, data);
}

/// <summary>Verifies MAC1 and MAC2 and makes cookie replies (CookieChecker).</summary>
public sealed class CookieChecker
{
    private Gvx.Sync.RWMutex _mu;
    private readonly byte[] _mac1Key = new byte[Blake2s.Size];
    private readonly byte[] _mac2Secret = new byte[Blake2s.Size];
    private long _mac2SecretSet = WgTime.Zero;
    private readonly byte[] _mac2EncryptionKey = new byte[ChaChaPoly.KeySize];

    internal IClock Clock = SystemClock.Instance;
    internal IRandom Rand = SystemRandom.Instance;

    /// <summary>Derives the MAC1 and cookie keys from pk (Init).</summary>
    public void Init(in NoisePublicKey pk)
    {
        _mu.Lock();
        Blake2s.Hash2(_mac1Key, "mac1----"u8, pk.Bytes);
        Blake2s.Hash2(_mac2EncryptionKey, "cookie--"u8, pk.Bytes);
        _mac2SecretSet = WgTime.Zero;
        _mu.Unlock();
    }

    /// <summary>Checks the MAC1 field of a handshake message (CheckMAC1).</summary>
    public bool CheckMAC1(ReadOnlySpan<byte> msg)
    {
        _mu.RLock();
        int smac2 = msg.Length - Blake2s.Size128;
        int smac1 = smac2 - Blake2s.Size128;
        Span<byte> mac1 = stackalloc byte[Blake2s.Size128];
        Blake2s.Mac128(mac1, _mac1Key, msg[..smac1]);
        _mu.RUnlock();
        return CryptographicOperations.FixedTimeEquals(mac1, msg[smac1..smac2]);
    }

    /// <summary>Checks the MAC2 field against the cookie of src (CheckMAC2).</summary>
    public bool CheckMAC2(ReadOnlySpan<byte> msg, ReadOnlySpan<byte> src)
    {
        _mu.RLock();
        try
        {
            if (WgTime.Since(Clock, _mac2SecretSet) > Device.CookieRefreshTime)
            {
                return false;
            }
            Span<byte> cookie = stackalloc byte[Blake2s.Size128];
            Blake2s.Mac128(cookie, _mac2Secret, src);
            int smac2 = msg.Length - Blake2s.Size128;
            Span<byte> mac2 = stackalloc byte[Blake2s.Size128];
            Blake2s.Mac128(mac2, cookie, msg[..smac2]);
            return CryptographicOperations.FixedTimeEquals(mac2, msg[smac2..]);
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Writes a cookie reply to msg into reply (64 bytes) (CreateReply).</summary>
    public void CreateReply(ReadOnlySpan<byte> msg, uint recv, ReadOnlySpan<byte> src, Span<byte> reply)
    {
        _mu.RLock();
        if (WgTime.Since(Clock, _mac2SecretSet) > Device.CookieRefreshTime)
        {
            _mu.RUnlock();
            _mu.Lock();
            Rand.Read(_mac2Secret);
            _mac2SecretSet = Clock.Now();
            _mu.Unlock();
            _mu.RLock();
        }
        Span<byte> cookie = stackalloc byte[Blake2s.Size128];
        Blake2s.Mac128(cookie, _mac2Secret, src);
        int smac2 = msg.Length - Blake2s.Size128;
        int smac1 = smac2 - Blake2s.Size128;
        BinaryPrimitives.WriteUInt32LittleEndian(reply, Noise.MessageCookieReplyType);
        BinaryPrimitives.WriteUInt32LittleEndian(reply[4..], recv);
        Span<byte> nonce = reply.Slice(8, ChaChaPoly.NonceSizeX);
        Rand.Read(nonce);
        ChaChaPoly.SealX(_mac2EncryptionKey, nonce, cookie, msg[smac1..smac2], reply.Slice(32, 32));
        _mu.RUnlock();
        CryptographicOperations.ZeroMemory(cookie);
    }
}

/// <summary>Adds MAC1 and MAC2 and consumes cookie replies (CookieGenerator).</summary>
public sealed class CookieGenerator
{
    private Gvx.Sync.RWMutex _mu;
    private readonly byte[] _mac1Key = new byte[Blake2s.Size];
    private readonly byte[] _mac2Cookie = new byte[Blake2s.Size128];
    private long _mac2CookieSet = WgTime.Zero;
    private bool _hasLastMAC1;
    private readonly byte[] _lastMAC1 = new byte[Blake2s.Size128];
    private readonly byte[] _mac2EncryptionKey = new byte[ChaChaPoly.KeySize];

    internal IClock Clock = SystemClock.Instance;

    /// <summary>Derives the MAC1 and cookie keys from pk (Init).</summary>
    public void Init(in NoisePublicKey pk)
    {
        _mu.Lock();
        Blake2s.Hash2(_mac1Key, "mac1----"u8, pk.Bytes);
        Blake2s.Hash2(_mac2EncryptionKey, "cookie--"u8, pk.Bytes);
        _mac2CookieSet = WgTime.Zero;
        _mu.Unlock();
    }

    /// <summary>Decrypts and stores the cookie of a reply (ConsumeReply).</summary>
    public bool ConsumeReply(ReadOnlySpan<byte> reply)
    {
        _mu.Lock();
        try
        {
            if (!_hasLastMAC1)
            {
                return false;
            }
            Span<byte> cookie = stackalloc byte[Blake2s.Size128];
            if (!ChaChaPoly.OpenX(_mac2EncryptionKey, reply.Slice(8, ChaChaPoly.NonceSizeX), reply.Slice(32, 32), _lastMAC1, cookie))
            {
                return false;
            }
            _mac2CookieSet = Clock.Now();
            cookie.CopyTo(_mac2Cookie);
            CryptographicOperations.ZeroMemory(cookie);
            return true;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Writes MAC1, and MAC2 when a fresh cookie exists, into msg (AddMacs).</summary>
    public void AddMacs(Span<byte> msg)
    {
        int smac2 = msg.Length - Blake2s.Size128;
        int smac1 = smac2 - Blake2s.Size128;
        _mu.Lock();
        Blake2s.Mac128(msg[smac1..smac2], _mac1Key, msg[..smac1]);
        msg[smac1..smac2].CopyTo(_lastMAC1);
        _hasLastMAC1 = true;
        if (WgTime.Since(Clock, _mac2CookieSet) <= Device.CookieRefreshTime)
        {
            Blake2s.Mac128(msg[smac2..], _mac2Cookie, msg[..smac2]);
        }
        _mu.Unlock();
    }
}

/// <summary>The handshake half of Device.</summary>
public sealed partial class Device
{
    private static readonly Exception ErrInvalidPublicKey = new InvalidOperationException("invalid public key");

    private bool NewPrivateKey(out NoisePrivateKey sk)
    {
        sk = default;
        _rand.Read(sk.Bytes);
        sk.Clamp();
        return true;
    }

    /// <summary>
    /// Writes a handshake initiation to peer into msg (148 bytes, MACs zero)
    /// (CreateMessageInitiation).
    /// </summary>
    public Exception? CreateMessageInitiation(Peer peer, Span<byte> msg)
    {
        _staticIdentity.RLock();
        Handshake handshake = peer.HandshakeState;
        handshake.Mutex.Lock();
        Span<byte> ss = stackalloc byte[X25519.Size];
        Span<byte> key = stackalloc byte[ChaChaPoly.KeySize];
        try
        {
            Noise.InitialHash.CopyTo(handshake.Hash, 0);
            Noise.InitialChainKey.CopyTo(handshake.ChainKey, 0);
            NewPrivateKey(out handshake.LocalEphemeral);

            handshake.MixHash(handshake.RemoteStatic.Bytes);

            msg[..Noise.MessageInitiationSize].Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(msg, Noise.MessageInitiationType);
            NoisePublicKey eph = handshake.LocalEphemeral.PublicKey();
            Span<byte> ephemeral = msg.Slice(Noise.InitEphemeral, 32);
            ((ReadOnlySpan<byte>)eph.Bytes).CopyTo(ephemeral);

            handshake.MixKey(ephemeral);
            handshake.MixHash(ephemeral);

            if (!handshake.LocalEphemeral.SharedSecret(handshake.RemoteStatic, ss))
            {
                return ErrInvalidPublicKey;
            }
            WgCrypto.KDF2(handshake.ChainKey, key, handshake.ChainKey, ss);
            Span<byte> stat = msg.Slice(Noise.InitStatic, 48);
            ChaChaPoly.Seal(key, Noise.ZeroNonce, _staticPublicKey.Bytes, handshake.Hash, stat);
            handshake.MixHash(stat);

            if (WgCrypto.IsZero(handshake.PrecomputedStaticStatic))
            {
                return ErrInvalidPublicKey;
            }
            WgCrypto.KDF2(handshake.ChainKey, key, handshake.ChainKey, handshake.PrecomputedStaticStatic);
            Span<byte> ts = stackalloc byte[Timestamp.Size];
            Tai64n.Tai64n.Stamp(_clock.WallUnixNanos()).Write(ts);
            Span<byte> timestamp = msg.Slice(Noise.InitTimestamp, 28);
            ChaChaPoly.Seal(key, Noise.ZeroNonce, ts, handshake.Hash, timestamp);

            _indexTable.Delete(handshake.LocalIndex);
            uint sender = _indexTable.NewIndexForHandshake(peer, handshake);
            BinaryPrimitives.WriteUInt32LittleEndian(msg[4..], sender);
            handshake.LocalIndex = sender;

            handshake.MixHash(timestamp);
            handshake.State = HandshakeState.InitiationCreated;
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ss);
            CryptographicOperations.ZeroMemory(key);
            handshake.Mutex.Unlock();
            _staticIdentity.RUnlock();
        }
    }

    /// <summary>Consumes a handshake initiation; returns its peer or null (ConsumeMessageInitiation).</summary>
    public Peer? ConsumeMessageInitiation(ReadOnlySpan<byte> msg)
    {
        if (BinaryPrimitives.ReadUInt32LittleEndian(msg) != Noise.MessageInitiationType)
        {
            return null;
        }
        Span<byte> hash = stackalloc byte[Blake2s.Size];
        Span<byte> chainKey = stackalloc byte[Blake2s.Size];
        Span<byte> ss = stackalloc byte[X25519.Size];
        Span<byte> key = stackalloc byte[ChaChaPoly.KeySize];
        NoisePublicKey peerPK = default;
        Span<byte> tsBytes = stackalloc byte[Timestamp.Size];
        ReadOnlySpan<byte> ephemeral = msg.Slice(Noise.InitEphemeral, 32);
        ReadOnlySpan<byte> stat = msg.Slice(Noise.InitStatic, 48);
        ReadOnlySpan<byte> tsField = msg.Slice(Noise.InitTimestamp, 28);
        NoisePublicKey msgEphemeral = NoisePublicKey.From(ephemeral);
        try
        {
            _staticIdentity.RLock();
            Peer? peer;
            try
            {
                Noise.MixHash(hash, Noise.InitialHash, _staticPublicKey.Bytes);
                Noise.MixHash(hash, hash, ephemeral);
                Noise.MixKey(chainKey, Noise.InitialChainKey, ephemeral);

                if (!_staticPrivateKey.SharedSecret(msgEphemeral, ss))
                {
                    return null;
                }
                WgCrypto.KDF2(chainKey, key, chainKey, ss);
                if (!ChaChaPoly.Open(key, Noise.ZeroNonce, stat, hash, peerPK.Bytes))
                {
                    return null;
                }
                Noise.MixHash(hash, hash, stat);

                peer = LookupPeer(peerPK);
                if (peer is null || !peer.IsRunning)
                {
                    return null;
                }
                Handshake handshake = peer.HandshakeState;

                handshake.Mutex.RLock();
                if (WgCrypto.IsZero(handshake.PrecomputedStaticStatic))
                {
                    handshake.Mutex.RUnlock();
                    return null;
                }
                WgCrypto.KDF2(chainKey, key, chainKey, handshake.PrecomputedStaticStatic);
                if (!ChaChaPoly.Open(key, Noise.ZeroNonce, tsField, hash, tsBytes))
                {
                    handshake.Mutex.RUnlock();
                    return null;
                }
                Noise.MixHash(hash, hash, tsField);
                Timestamp timestamp = Timestamp.Read(tsBytes);

                bool replay = !timestamp.After(handshake.LastTimestamp);
                bool flood = WgTime.Since(_clock, handshake.LastInitiationConsumption) <= HandshakeInitationRate;
                handshake.Mutex.RUnlock();
                if (replay)
                {
                    LogVerbose($"{peer} - ConsumeMessageInitiation: handshake replay @ {TimestampString(timestamp)}");
                    return null;
                }
                if (flood)
                {
                    LogVerbose($"{peer} - ConsumeMessageInitiation: handshake flood");
                    return null;
                }

                handshake.Mutex.Lock();
                hash.CopyTo(handshake.Hash);
                chainKey.CopyTo(handshake.ChainKey);
                handshake.RemoteIndex = BinaryPrimitives.ReadUInt32LittleEndian(msg[4..]);
                handshake.RemoteEphemeral = msgEphemeral;
                if (timestamp.After(handshake.LastTimestamp))
                {
                    handshake.LastTimestamp = timestamp;
                }
                long now = _clock.Now();
                if (handshake.LastInitiationConsumption == WgTime.Zero || now > handshake.LastInitiationConsumption)
                {
                    handshake.LastInitiationConsumption = now;
                }
                handshake.State = HandshakeState.InitiationConsumed;
                handshake.Mutex.Unlock();
            }
            finally
            {
                _staticIdentity.RUnlock();
            }
            return peer;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hash);
            CryptographicOperations.ZeroMemory(chainKey);
            CryptographicOperations.ZeroMemory(ss);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static string TimestampString(Timestamp t)
    {
        // Timestamp.String: time.Unix(secs-base, nanos).String() in local time.
        long secs = (long)(t.Secs - 0x400000000000000a);
        return Gvx.Time.GoTime.FromUnix(secs, t.Nano).ToString();
    }

    /// <summary>Writes a handshake response to peer into msg (92 bytes, MACs zero) (CreateMessageResponse).</summary>
    public Exception? CreateMessageResponse(Peer peer, Span<byte> msg)
    {
        Handshake handshake = peer.HandshakeState;
        handshake.Mutex.Lock();
        Span<byte> ss = stackalloc byte[X25519.Size];
        Span<byte> tau = stackalloc byte[Blake2s.Size];
        Span<byte> key = stackalloc byte[ChaChaPoly.KeySize];
        try
        {
            if (handshake.State != HandshakeState.InitiationConsumed)
            {
                return new InvalidOperationException("handshake initiation must be consumed first");
            }
            _indexTable.Delete(handshake.LocalIndex);
            handshake.LocalIndex = _indexTable.NewIndexForHandshake(peer, handshake);

            msg[..Noise.MessageResponseSize].Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(msg, Noise.MessageResponseType);
            BinaryPrimitives.WriteUInt32LittleEndian(msg[4..], handshake.LocalIndex);
            BinaryPrimitives.WriteUInt32LittleEndian(msg[8..], handshake.RemoteIndex);

            NewPrivateKey(out handshake.LocalEphemeral);
            NoisePublicKey eph = handshake.LocalEphemeral.PublicKey();
            Span<byte> ephemeral = msg.Slice(Noise.RespEphemeral, 32);
            ((ReadOnlySpan<byte>)eph.Bytes).CopyTo(ephemeral);
            handshake.MixHash(ephemeral);
            handshake.MixKey(ephemeral);

            if (!handshake.LocalEphemeral.SharedSecret(handshake.RemoteEphemeral, ss))
            {
                return ErrInvalidPublicKey;
            }
            handshake.MixKey(ss);
            if (!handshake.LocalEphemeral.SharedSecret(handshake.RemoteStatic, ss))
            {
                return ErrInvalidPublicKey;
            }
            handshake.MixKey(ss);

            WgCrypto.KDF3(handshake.ChainKey, tau, key, handshake.ChainKey, handshake.PresharedKey.Bytes);
            handshake.MixHash(tau);

            Span<byte> empty = msg.Slice(Noise.RespEmpty, ChaChaPoly.TagSize);
            ChaChaPoly.Seal(key, Noise.ZeroNonce, default, handshake.Hash, empty);
            handshake.MixHash(empty);

            handshake.State = HandshakeState.ResponseCreated;
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ss);
            CryptographicOperations.ZeroMemory(tau);
            CryptographicOperations.ZeroMemory(key);
            handshake.Mutex.Unlock();
        }
    }

    /// <summary>Consumes a handshake response; returns its peer or null (ConsumeMessageResponse).</summary>
    public Peer? ConsumeMessageResponse(ReadOnlySpan<byte> msg)
    {
        if (BinaryPrimitives.ReadUInt32LittleEndian(msg) != Noise.MessageResponseType)
        {
            return null;
        }
        IndexTableEntry lookup = _indexTable.Lookup(BinaryPrimitives.ReadUInt32LittleEndian(msg[8..]));
        Handshake? handshake = lookup.Handshake;
        if (handshake is null)
        {
            return null;
        }
        Span<byte> hash = stackalloc byte[Blake2s.Size];
        Span<byte> chainKey = stackalloc byte[Blake2s.Size];
        NoisePrivateKey localEphemeral = default;
        Peer? peer = null;
        try
        {
            if (!ConsumeResponseKeys(handshake, msg, hash, chainKey, ref localEphemeral))
            {
                return null;
            }
            handshake.Mutex.Lock();
            if (handshake.State == HandshakeState.InitiationCreated && handshake.LocalEphemeral.KeyEquals(localEphemeral))
            {
                hash.CopyTo(handshake.Hash);
                chainKey.CopyTo(handshake.ChainKey);
                handshake.RemoteIndex = BinaryPrimitives.ReadUInt32LittleEndian(msg[4..]);
                handshake.State = HandshakeState.ResponseConsumed;
                peer = lookup.Peer;
            }
            handshake.Mutex.Unlock();
            return peer;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hash);
            CryptographicOperations.ZeroMemory(chainKey);
            localEphemeral.Clear();
        }
    }

    private bool ConsumeResponseKeys(Handshake handshake, ReadOnlySpan<byte> msg, Span<byte> hash, Span<byte> chainKey, ref NoisePrivateKey localEphemeral)
    {
        Span<byte> ss = stackalloc byte[X25519.Size];
        Span<byte> tau = stackalloc byte[Blake2s.Size];
        Span<byte> key = stackalloc byte[ChaChaPoly.KeySize];
        ReadOnlySpan<byte> ephemeral = msg.Slice(Noise.RespEphemeral, 32);
        NoisePublicKey msgEphemeral = NoisePublicKey.From(ephemeral);
        handshake.Mutex.RLock();
        try
        {
            if (handshake.State != HandshakeState.InitiationCreated)
            {
                return false;
            }
            _staticIdentity.RLock();
            try
            {
                Noise.MixHash(hash, handshake.Hash, ephemeral);
                Noise.MixKey(chainKey, handshake.ChainKey, ephemeral);

                if (!handshake.LocalEphemeral.SharedSecret(msgEphemeral, ss))
                {
                    return false;
                }
                Noise.MixKey(chainKey, chainKey, ss);
                CryptographicOperations.ZeroMemory(ss);

                if (!_staticPrivateKey.SharedSecret(msgEphemeral, ss))
                {
                    return false;
                }
                Noise.MixKey(chainKey, chainKey, ss);
                CryptographicOperations.ZeroMemory(ss);

                WgCrypto.KDF3(chainKey, tau, key, chainKey, handshake.PresharedKey.Bytes);
                Noise.MixHash(hash, hash, tau);

                ReadOnlySpan<byte> empty = msg.Slice(Noise.RespEmpty, ChaChaPoly.TagSize);
                if (!ChaChaPoly.Open(key, Noise.ZeroNonce, empty, hash, default))
                {
                    return false;
                }
                Noise.MixHash(hash, hash, empty);
                localEphemeral = handshake.LocalEphemeral;
                return true;
            }
            finally
            {
                _staticIdentity.RUnlock();
            }
        }
        finally
        {
            handshake.Mutex.RUnlock();
            CryptographicOperations.ZeroMemory(ss);
            CryptographicOperations.ZeroMemory(tau);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Drops a keypair's index and its slot reference (DeleteKeypair).</summary>
    public void DeleteKeypair(Keypair? key)
    {
        if (key is not null)
        {
            _indexTable.Delete(key.LocalIndex);
            key.Retire();
        }
    }
}

/// <summary>The session half of Peer.</summary>
public sealed partial class Peer
{
    /// <summary>Derives a new keypair from the handshake state (BeginSymmetricSession).</summary>
    public Exception? BeginSymmetricSession()
    {
        Device device = _device;
        Handshake handshake = HandshakeState;
        handshake.Mutex.Lock();
        Span<byte> sendKey = stackalloc byte[ChaChaPoly.KeySize];
        Span<byte> recvKey = stackalloc byte[ChaChaPoly.KeySize];
        try
        {
            bool isInitiator;
            if (handshake.State == Wireguard.HandshakeState.ResponseConsumed)
            {
                WgCrypto.KDF2(sendKey, recvKey, handshake.ChainKey, default);
                isInitiator = true;
            }
            else if (handshake.State == Wireguard.HandshakeState.ResponseCreated)
            {
                WgCrypto.KDF2(recvKey, sendKey, handshake.ChainKey, default);
                isInitiator = false;
            }
            else
            {
                return new InvalidOperationException($"invalid state for keypair derivation: {Noise.StateString(handshake.State)}");
            }

            CryptographicOperations.ZeroMemory(handshake.ChainKey);
            CryptographicOperations.ZeroMemory(handshake.Hash);
            handshake.LocalEphemeral.Clear();
            handshake.State = Wireguard.HandshakeState.Zeroed;

            var keypair = new Keypair(sendKey, recvKey, isInitiator, device.Clock.Now(), handshake.LocalIndex, handshake.RemoteIndex);
            keypair.ReplayFilter.Reset();

            device.IndexTableRef.SwapIndexForKeypair(handshake.LocalIndex, keypair);
            handshake.LocalIndex = 0;

            Keypairs keypairs = KeypairsState;
            keypairs.Mu.Lock();
            Keypair? previous = keypairs.Previous;
            Keypair? next = keypairs.LoadNext();
            Keypair? current = keypairs.CurrentKp;
            if (isInitiator)
            {
                if (next is not null)
                {
                    keypairs.StoreNext(null);
                    keypairs.Previous = next;
                    device.DeleteKeypair(current);
                }
                else
                {
                    keypairs.Previous = current;
                }
                device.DeleteKeypair(previous);
                Volatile.Write(ref keypairs.CurrentKp, keypair);
            }
            else
            {
                keypairs.StoreNext(keypair);
                device.DeleteKeypair(next);
                keypairs.Previous = null;
                device.DeleteKeypair(previous);
            }
            keypairs.Mu.Unlock();
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sendKey);
            CryptographicOperations.ZeroMemory(recvKey);
            handshake.Mutex.Unlock();
        }
    }

    /// <summary>Promotes next to current on its first packet (ReceivedWithKeypair).</summary>
    public bool ReceivedWithKeypair(Keypair receivedKeypair)
    {
        Keypairs keypairs = KeypairsState;
        if (keypairs.LoadNext() != receivedKeypair)
        {
            return false;
        }
        keypairs.Mu.Lock();
        try
        {
            if (keypairs.LoadNext() != receivedKeypair)
            {
                return false;
            }
            Keypair? old = keypairs.Previous;
            keypairs.Previous = keypairs.CurrentKp;
            _device.DeleteKeypair(old);
            Volatile.Write(ref keypairs.CurrentKp, keypairs.LoadNext());
            keypairs.StoreNext(null);
            return true;
        }
        finally
        {
            keypairs.Mu.Unlock();
        }
    }
}
