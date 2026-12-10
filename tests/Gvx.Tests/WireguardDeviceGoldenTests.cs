// Differential tests for the Gvx.Wireguard device. They replay
// tests/golden/wgdevice from oracle/golden_wgdevice.go, which runs a shadow
// copy of wireguard-go's device package over the seams that
// WireguardFakes.cs mirrors.

using System.Buffers.Binary;
using System.Text;
using Gvx.Wireguard;
using Gvx.Wireguard.Conn;
using Gvx.Wireguard.Crypto;

namespace Gvx.Tests;

public class WireguardDeviceGoldenTests
{
    private static string KeyHex(byte seed)
    {
        byte[] k = new byte[32];
        for (int i = 0; i < 32; i++)
        {
            k[i] = (byte)(seed + (i * 7));
        }
        return Convert.ToHexStringLower(k);
    }

    private static string X(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    private static (Device D, WgFakeBind B) NewDev(byte privSeed, WgFakeClock clock, WgDetRandom rand)
    {
        var b = new WgFakeBind();
        var d = new Device(new WgFakeTun(), b, null, new DeviceOptions { Clock = clock, Random = rand, Workers = 2 });
        Assert.Null(d.IpcSet("private_key=" + KeyHex(privSeed) + "\n"));
        return (d, b);
    }

    private static string PubHex(Device d) => d.IpcGetPublicKeyForTest();

    private static string Err(Exception? e) => e is null ? "<nil>" : e.Message;

    private static string B(bool v) => v ? "true" : "false";

    private static string HsState(string who, Peer p)
    {
        Handshake h = p.HandshakeState;
        h.Mutex.RLock();
        try
        {
            return $"state {who} {Noise.StateString(h.State)} hash={X(h.Hash)} chain={X(h.ChainKey)} remote_index={h.RemoteIndex}";
        }
        finally
        {
            h.Mutex.RUnlock();
        }
    }

    private static List<string> Handshake()
    {
        var o = new List<string>();
        foreach (bool psk in new[] { false, true })
        {
            var rand = new WgDetRandom(0x5eed0001);
            var clock = new WgFakeClock(rand);
            o.Add($"scenario psk={B(psk)}");
            (Device a, _) = NewDev(1, clock, rand);
            (Device b, _) = NewDev(100, clock, rand);
            string pskLine = psk ? "preshared_key=" + KeyHex(200) + "\n" : "";
            Assert.Null(a.IpcSet("public_key=" + PubHex(b) + "\n" + pskLine + "endpoint=127.0.0.1:2\nallowed_ip=10.0.0.2/32\n"));
            Assert.Null(b.IpcSet("public_key=" + PubHex(a) + "\n" + pskLine + "endpoint=127.0.0.1:1\nallowed_ip=10.0.0.1/32\n"));
            o.Add($"pub a={PubHex(a)} b={PubHex(b)}");
            Peer pa = a.LookupPeer(PubKey(PubHex(b)))!;
            Peer pb = b.LookupPeer(PubKey(PubHex(a)))!;
            pa.Start();
            pb.Start();

            byte[] init = new byte[Noise.MessageInitiationSize];
            Assert.Null(a.CreateMessageInitiation(pa, init));
            pa.CookieGen.AddMacs(init);
            o.Add($"init {X(init)}");
            o.Add(HsState("a", pa));
            o.Add($"mac1 b={B(b.CookieCheckerForTest.CheckMAC1(init))} a={B(a.CookieCheckerForTest.CheckMAC1(init))}");
            o.Add($"consume_init {B(b.ConsumeMessageInitiation(init) == pb)}");
            o.Add(HsState("b", pb));
            o.Add($"consume_init_replay {B(b.ConsumeMessageInitiation(init) is not null)}");
            byte[] bad = (byte[])init.Clone();
            bad[50] ^= 1;
            o.Add($"consume_init_tampered {B(b.ConsumeMessageInitiation(bad) is not null)}");

            byte[] rb = new byte[Noise.MessageResponseSize];
            Assert.Null(b.CreateMessageResponse(pb, rb));
            pb.CookieGen.AddMacs(rb);
            o.Add($"resp {X(rb)}");
            o.Add(HsState("b", pb));
            o.Add($"begin b {Err(pb.BeginSymmetricSession())}");
            o.Add($"consume_resp {B(a.ConsumeMessageResponse(rb) == pa)}");
            o.Add(HsState("a", pa));
            o.Add($"consume_resp_again {B(a.ConsumeMessageResponse(rb) is not null)}");
            o.Add($"begin a {Err(pa.BeginSymmetricSession())}");
            o.Add($"begin a again {Err(pa.BeginSymmetricSession())}");

            Keypair ka = pa.KeypairsState.CurrentKp!;
            Keypair kb = pb.KeypairsState.LoadNext()!;
            o.Add($"keypairs a.current={B(true)} a.next={B(pa.KeypairsState.LoadNext() is not null)} b.current={B(pb.KeypairsState.CurrentKp is not null)} b.next={B(true)} init={B(ka.IsInitiator)}/{B(kb.IsInitiator)} idx={ka.LocalIndex},{ka.RemoteIndex}/{kb.LocalIndex},{kb.RemoteIndex}");

            int[] lens = [0, 1, 20, 100, 1400];
            for (int i = 0; i < lens.Length; i++)
            {
                int n = lens[i];
                int pad = Device.CalculatePaddingSize(n, 1420);
                byte[] msg = new byte[16 + n + pad + 16];
                for (int j = 0; j < n; j++)
                {
                    msg[16 + j] = (byte)((j * 13) + i);
                }
                ulong ctr = (ulong)(i * 3);
                byte[] nonce = new byte[12];
                BinaryPrimitives.WriteUInt64LittleEndian(nonce.AsSpan(4), ctr);
                BinaryPrimitives.WriteUInt32LittleEndian(msg, Noise.MessageTransportType);
                BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(4), ka.RemoteIndex);
                BinaryPrimitives.WriteUInt64LittleEndian(msg.AsSpan(8), ctr);
                byte[] pt = msg.AsSpan(16, n + pad).ToArray();
                Assert.True(ka.Send.Seal(nonce, msg.AsSpan(16, n + pad), msg.AsSpan(16)));
                o.Add($"transport a {n} {ctr} {X(msg)}");
                byte[] back = new byte[n + pad];
                bool ok = kb.Receive.Open(nonce, msg.AsSpan(16), back);
                o.Add($"open b {B(ok)} {back.Length}");
                byte[] out2 = new byte[pt.Length + 16];
                Assert.True(kb.Send.Seal(nonce, pt, out2));
                o.Add($"transport b {n} {X(out2)}");
            }

            byte[] src = new byte[18];
            int srcLen = new StdNetEndpoint(GoNetip.ParseAddrPort("192.0.2.7:51820")).DstToBytes(src);
            src = src[..srcLen];
            CookieChecker cc = b.CookieCheckerForTest;
            o.Add($"mac2 before {B(cc.CheckMAC2(init, src))}");
            byte[] cr = new byte[Noise.MessageCookieReplySize];
            cc.CreateReply(init, BinaryPrimitives.ReadUInt32LittleEndian(init.AsSpan(4)), src, cr);
            o.Add($"cookie {X(cr)}");
            o.Add($"consume_cookie {B(pa.CookieGen.ConsumeReply(cr))}");
            clock.Advance(1_000_000_000);
            byte[] init2 = new byte[Noise.MessageInitiationSize];
            Assert.Null(a.CreateMessageInitiation(pa, init2));
            pa.CookieGen.AddMacs(init2);
            o.Add($"init2 {X(init2)}");
            o.Add($"mac2 after {B(cc.CheckMAC2(init2, src))} {B(cc.CheckMAC2(init2, src.AsSpan(0, 5)))}");
            clock.Advance(Device.CookieRefreshTime + 1_000_000_000);
            o.Add($"mac2 expired {B(cc.CheckMAC2(init2, src))}");
            o.Add($"consume_init2 {B(b.ConsumeMessageInitiation(init2) == pb)}");
            o.Add(HsState("b", pb));
            a.Close();
            b.Close();
        }
        return o;
    }

    private static NoisePublicKey PubKey(string hex)
    {
        NoisePublicKey k = default;
        Assert.Null(k.FromHex(hex));
        return k;
    }

    [Fact]
    public void HandshakeGolden() => Assert.Equal(Golden.Lines("wgdevice", "handshake.txt"), Handshake());

    // canonGet in the emitter: sorted peer sections joined with "|".
    private static string CanonGet(string s)
    {
        string[] lines = s.TrimEnd('\n').Split('\n');
        var head = new List<string>();
        var peers = new List<string>();
        foreach (string l in lines)
        {
            if (l.StartsWith("public_key=", StringComparison.Ordinal))
            {
                peers.Add(l);
                continue;
            }
            if (peers.Count == 0)
            {
                head.Add(l);
            }
            else
            {
                peers[^1] += "|" + l;
            }
        }
        peers.Sort(StringComparer.Ordinal);
        return string.Join("|", head.Concat(peers));
    }

    [Fact]
    public void UapiGolden()
    {
        string[] lines = Golden.Lines("wgdevice", "uapi.txt");
        var rand = new WgDetRandom(0x5eed0002);
        var clock = new WgFakeClock(rand);
        (Device d, _) = NewDev(1, clock, rand);
        int i = 0;
        for (; i < lines.Length && lines[i].StartsWith("set ", StringComparison.Ordinal); i += 2)
        {
            string line = lines[i];
            int arrow = line.LastIndexOf(" => ", StringComparison.Ordinal);
            int quoteEnd = line.IndexOf("\" => ", StringComparison.Ordinal);
            string input = GoTokens.Unquote(line[4..(quoteEnd + 1)]);
            Exception? err = d.IpcSet(input);
            string res = err is null ? "ok" : $"err {err.Message} code={((IPCError)err).Code}";
            Assert.Equal(line, $"set {line[4..(quoteEnd + 1)]} => {res}");
            _ = arrow;
            Assert.Equal(lines[i + 1], "get " + CanonGet(d.IpcGet()));
        }
        for (; i < lines.Length; i++)
        {
            string[] f = lines[i].Split(' ');
            GoNetip.Addr a = GoNetip.ParseAddr(f[1]);
            Peer? p = d.AllowedIps.Lookup(a.Is4 ? a.As4() : a.As16());
            NoisePublicKey rk = p?.RemoteStatic ?? default;
            string who = p is null ? "nil" : X(((ReadOnlySpan<byte>)rk.Bytes)[..4]);
            Assert.Equal(lines[i], $"lookup {f[1]} => {who}");
        }
        d.Close();
    }

    [Fact]
    public void TimersGolden()
    {
        var o = new List<string>();
        foreach (int pka in new[] { 0, 25 })
        {
            var rand = new WgDetRandom(0x5eed0003 + (ulong)pka);
            var clock = new WgFakeClock(rand);
            o.Add($"scenario pka={pka}");
            (Device d, WgFakeBind bind) = NewDev(1, clock, rand);
            Assert.Null(d.IpcSet($"public_key={KeyHex(30)}\nendpoint=192.0.2.9:51820\nallowed_ip=10.0.0.0/8\npersistent_keepalive_interval={pka}\n"));
            Assert.Null(d.Up());
            Peer p = d.LookupPeer(PubKey(KeyHex(30)))!;
            if (pka == 0)
            {
                p.SendKeepalive();
            }
            void Dump()
            {
                foreach (byte[] s in bind.Take())
                {
                    o.Add($"t={clock.NowNs / 1_000_000} send type={BinaryPrimitives.ReadUInt32LittleEndian(s)} len={s.Length} sender={BinaryPrimitives.ReadUInt32LittleEndian(s.AsSpan(4))}");
                }
            }
            Dump();
            for (int i = 0; i < 700; i++)
            {
                clock.Advance(1_000_000_000);
                Dump();
                if (i == 120)
                {
                    o.Add($"t={clock.NowNs / 1_000_000} staged={p.Staged.Count} attempts={p.HandshakeAttemptsForTest} zero_pending={B(p.ZeroKeyMaterialPendingForTest)}");
                }
            }
            o.Add($"t={clock.NowNs / 1_000_000} end attempts={p.HandshakeAttemptsForTest}");
            d.Close();
        }
        Assert.Equal(Golden.Lines("wgdevice", "timers.txt"), o);
    }
}
