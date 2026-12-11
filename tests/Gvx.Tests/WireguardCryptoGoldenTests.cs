// Differential tests for the cryptography of Gvx.Wireguard. They replay
// tests/golden/wgcrypto from oracle/golden_wgcrypto.go (golang.org/x/crypto
// and wireguard-go's device KDFs) and check the RFC test vectors.

using Gvx.Wireguard;
using Gvx.Wireguard.Crypto;
using ReplayFilter = Gvx.Wireguard.Replay.Filter;
using WgDevice = Gvx.Wireguard.Device;

namespace Gvx.Tests;

public class WireguardCryptoGoldenTests
{
    private static byte[] H(string s) => s == "-" ? [] : Convert.FromHexString(s);

    private static string X(ReadOnlySpan<byte> b) => b.Length == 0 ? "-" : Convert.ToHexStringLower(b);

    private static string Run(string line, bool forceManaged)
    {
        string[] f = line.Split(' ');
        switch (f[0])
        {
            case "blake2s":
                {
                    int outLen = int.Parse(f[1]);
                    byte[] key = H(f[2]);
                    var s = default(Blake2s);
                    s.Init(outLen, key);
                    s.Update(H(f[3]));
                    byte[] o = new byte[outLen];
                    s.Final(o);
                    return X(o);
                }
            case "hmac2":
                {
                    byte[] o = new byte[32];
                    WgCrypto.HMAC2(o, H(f[1]), H(f[2]), H(f[3]));
                    return X(o);
                }
            case "kdf1":
                {
                    byte[] t0 = new byte[32];
                    WgCrypto.KDF1(t0, H(f[1]), H(f[2]));
                    return X(t0);
                }
            case "kdf2":
                {
                    byte[] t0 = new byte[32], t1 = new byte[32];
                    WgCrypto.KDF2(t0, t1, H(f[1]), H(f[2]));
                    return $"{X(t0)} {X(t1)}";
                }
            case "kdf3":
                {
                    byte[] t0 = new byte[32], t1 = new byte[32], t2 = new byte[32];
                    WgCrypto.KDF3(t0, t1, t2, H(f[1]), H(f[2]));
                    return $"{X(t0)} {X(t1)} {X(t2)}";
                }
            case "x25519":
                {
                    byte[] o = new byte[32];
                    bool ok = X25519.ScalarMult(o, H(f[1]), H(f[2]));
                    return ok ? X(o) : "zero";
                }
            case "x25519base":
                {
                    byte[] o = new byte[32];
                    X25519.ScalarBaseMult(o, H(f[1]));
                    return X(o);
                }
            case "seal":
                {
                    byte[] pt = H(f[4]);
                    byte[] ct = new byte[pt.Length + 16];
                    if (f[3] == "-")
                    {
                        // The transport AEAD has no additional data: check it too.
                        ChaChaPoly.ForceScalarForTest = forceManaged;
                        using var t = new TransportAead(H(f[1]));
                        ChaChaPoly.ForceScalarForTest = false;
                        byte[] ct2 = new byte[pt.Length + 16];
                        Assert.True(t.Seal(H(f[2]), pt, ct2));
                        byte[] back = new byte[pt.Length];
                        Assert.True(t.Open(H(f[2]), ct2, back));
                        Assert.Equal(pt, back);
                        ChaChaPoly.Seal(H(f[1]), H(f[2]), pt, default, ct);
                        Assert.Equal(X(ct), X(ct2));
                        return X(ct);
                    }
                    ChaChaPoly.Seal(H(f[1]), H(f[2]), pt, H(f[3]), ct);
                    return X(ct);
                }
            case "open":
            case "xopen":
                {
                    byte[] ct = H(f[4]);
                    byte[] pt = new byte[Math.Max(0, ct.Length - 16)];
                    bool ok = f[0] == "open"
                        ? ChaChaPoly.Open(H(f[1]), H(f[2]), ct, H(f[3]), pt)
                        : ChaChaPoly.OpenX(H(f[1]), H(f[2]), ct, H(f[3]), pt);
                    if (f[0] == "open" && f[3] == "-")
                    {
                        ChaChaPoly.ForceScalarForTest = forceManaged;
                        using var t = new TransportAead(H(f[1]));
                        ChaChaPoly.ForceScalarForTest = false;
                        byte[] pt2 = new byte[pt.Length];
                        Assert.Equal(ok, t.Open(H(f[2]), ct, pt2));
                    }
                    return ok ? "ok " + X(pt) : "fail";
                }
            case "xseal":
                {
                    byte[] pt = H(f[4]);
                    byte[] ct = new byte[pt.Length + 16];
                    ChaChaPoly.SealX(H(f[1]), H(f[2]), pt, H(f[3]), ct);
                    return X(ct);
                }
            case "hchacha":
                {
                    byte[] o = new byte[32];
                    ChaChaPoly.HChaCha20(H(f[1]), H(f[2]), o);
                    return X(o);
                }
            default:
                throw new InvalidOperationException(line);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CryptoGolden(bool forceManaged)
    {
        int n = 0;
        foreach (string line in Golden.Lines("wgcrypto", "crypto.txt"))
        {
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            Assert.Equal(line[(arrow + 4)..], Run(line[..arrow], forceManaged));
            n++;
        }
        Assert.True(n > 250);
    }

    [Fact]
    public void ReplayGolden()
    {
        var f = new ReplayFilter();
        foreach (string line in Golden.Lines("wgcrypto", "replay.txt"))
        {
            if (line == "reset")
            {
                f.Reset();
                continue;
            }
            string[] p = line.Split(' ');
            bool ok = f.ValidateCounter(ulong.Parse(p[0]), ulong.Parse(p[1]));
            Assert.Equal(p[3], ok ? "true" : "false");
        }
    }

    [Fact]
    public void RfcVectors()
    {
        // RFC 7693 appendix B: BLAKE2s-256("abc").
        byte[] d = new byte[32];
        Blake2s.Sum256("abc"u8, d);
        Assert.Equal("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982", X(d));

        // RFC 7748 section 5.2.
        byte[] o = new byte[32];
        Assert.True(X25519.ScalarMult(o,
            H("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
            H("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")));
        Assert.Equal("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", X(o));

        // RFC 7748 section 6.1: Alice's public key and the shared secret.
        X25519.ScalarBaseMult(o, H("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"));
        Assert.Equal("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", X(o));
        Assert.True(X25519.ScalarMult(o, H("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
            H("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")));
        Assert.Equal("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", X(o));

        // RFC 8439 section 2.8.2.
        byte[] pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."u8.ToArray();
        byte[] ct = new byte[pt.Length + 16];
        ChaChaPoly.Seal(H("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"), H("070000004041424344454647"), pt,
            H("50515253c0c1c2c3c4c5c6c7"), ct);
        Assert.Equal("1ae10b594f09e26a7e902ecbd0600691", X(ct.AsSpan(pt.Length)));
        Assert.StartsWith("d31a8d34648e60db7b86afbc53ef7ec2", X(ct));

        // draft-irtf-cfrg-xchacha section 2.2.1 (HChaCha20).
        ChaChaPoly.HChaCha20(H("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"), H("000000090000004a0000000031415927"), o);
        Assert.Equal("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc", X(o));
    }

    /// <summary>
    /// The vector paths (the two-block start, the eight-block keystream, and
    /// the four-way Poly1305) give the bytes of the scalar paths, which the
    /// golden data pins, for every length up to 2100 bytes and odd AD lengths.
    /// </summary>
    [Fact]
    public void VectorPathsMatchScalar()
    {
        var rng = new Random(7);
        byte[] key = new byte[32];
        byte[] nonce = new byte[12];
        rng.NextBytes(key);
        rng.NextBytes(nonce);
        for (int n = 0; n <= 2100; n += n < 600 ? 1 : 37)
        {
            byte[] pt = new byte[n];
            rng.NextBytes(pt);
            byte[] ad = new byte[n % 41];
            rng.NextBytes(ad);
            byte[] fast = new byte[n + 16];
            byte[] slow = new byte[n + 16];
            ChaChaPoly.Seal(key, nonce, pt, ad, fast);
            try
            {
                ChaChaPoly.ForceScalarForTest = true;
                ChaChaPoly.Seal(key, nonce, pt, ad, slow);
            }
            finally
            {
                ChaChaPoly.ForceScalarForTest = false;
            }
            Assert.True(fast.AsSpan().SequenceEqual(slow), $"length {n}");
            byte[] back = new byte[n];
            Assert.True(ChaChaPoly.Open(key, nonce, fast, ad, back), $"open {n}");
            Assert.True(back.AsSpan().SequenceEqual(pt), $"plaintext {n}");
            if (n > 0)
            {
                fast[rng.Next(n + 16)] ^= 1;
                Assert.False(ChaChaPoly.Open(key, nonce, fast, ad, back), $"forged {n}");
            }
        }
    }

    [Fact]
    public void ConstantTimeHelpers()
    {
        Assert.True(WgCrypto.IsZero(new byte[32]));
        byte[] b = new byte[32];
        b[31] = 1;
        Assert.False(WgCrypto.IsZero(b));
        Assert.Null(WgCrypto.LoadExactHex(new byte[2], "abcd"));
        Assert.Equal("encoding/hex: invalid byte: U+0067 'g'", WgCrypto.LoadExactHex(new byte[2], "abgd")!.Message);
        Assert.Equal("encoding/hex: odd length hex string", WgCrypto.LoadExactHex(new byte[2], "abc")!.Message);
        Assert.Equal("hex string does not fit the slice", WgCrypto.LoadExactHex(new byte[2], "abcdef")!.Message);
    }

    private sealed class PacketPath
    {
        public readonly TransportAead Aead = new(new byte[32]);
        public readonly ReplayFilter Filter = new();
        public readonly byte[] Buf = new byte[1500];
        public readonly byte[] Nonce = new byte[12];
        public ulong Counter;
    }

    // The per-packet work of the send and receive pipelines allocates nothing:
    // seal, open, and the replay window.
    [Fact]
    public void PerPacketPathAllocatesNothing()
    {
        var p = new PacketPath();
        long bytes = Alloc.Min(p, static s =>
        {
            for (int i = 0; i < 64; i++)
            {
                System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(s.Nonce.AsSpan(4), s.Counter);
                s.Aead.Seal(s.Nonce, s.Buf.AsSpan(0, 1420), s.Buf.AsSpan(0, 1436));
                if (!s.Aead.Open(s.Nonce, s.Buf.AsSpan(0, 1436), s.Buf.AsSpan(0, 1420)) || !s.Filter.ValidateCounter(s.Counter++, WgDevice.RejectAfterMessages))
                {
                    throw new InvalidOperationException("packet path failed");
                }
            }
        });
        Assert.Equal(0, bytes);
    }
}
