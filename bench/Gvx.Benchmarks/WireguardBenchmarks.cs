using System.Buffers.Binary;
using BenchmarkDotNet.Attributes;
using Gvx.Wireguard;
using Gvx.Wireguard.Conn;
using Gvx.Wireguard.Crypto;
using Gvx.Wireguard.Tun;
using WgDevice = Gvx.Wireguard.Device;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_wireguard_test.go.

[Config(typeof(PortConfig))]
public class WireguardTransportBench
{
    private TransportAead _aead = null!;
    private readonly byte[] _buf = new byte[WgDevice.MaxMessageSize];
    private readonly byte[] _nonce = new byte[ChaChaPoly.NonceSize];
    private byte[] _ct = [];
    private byte[] _dst = [];
    private ulong _ctr;
    private int _n;

    [Params("64", "1420")]
    public string Case { get; set; } = "";

    [GlobalSetup]
    public void Setup()
    {
        _aead = new TransportAead(Key(3));
        int n = int.Parse(Case);
        _n = n;
        byte[] pt = new byte[(n + 15) & ~15];
        _ct = new byte[pt.Length + 16];
        Array.Clear(_nonce);
        _aead.Seal(_nonce, pt, _ct);
        _dst = new byte[pt.Length];
    }

    internal static byte[] Key(byte seed)
    {
        byte[] k = new byte[32];
        for (int i = 0; i < 32; i++)
        {
            k[i] = (byte)(seed + (i * 7));
        }
        return k;
    }

    [Benchmark(Description = "Wireguard/Seal")]
    public int Seal()
    {
        int n = _n;
        Span<byte> buf = _buf;
        BinaryPrimitives.WriteUInt32LittleEndian(buf, Noise.MessageTransportType);
        BinaryPrimitives.WriteUInt32LittleEndian(buf[4..], 0x01020304);
        BinaryPrimitives.WriteUInt64LittleEndian(buf[8..], _ctr);
        int p = (16 - (n % 16)) % 16;
        buf.Slice(16 + n, p).Clear();
        Span<byte> nonce = stackalloc byte[ChaChaPoly.NonceSize];
        nonce.Clear();
        BinaryPrimitives.WriteUInt64LittleEndian(nonce[4..], _ctr);
        _aead.Seal(nonce, buf.Slice(16, n + p), buf.Slice(16, n + p + 16));
        _ctr++;
        return n + p + 32;
    }

    [Benchmark(Description = "Wireguard/Open")]
    public int Open()
    {
        if (!_aead.Open(_nonce, _ct, _dst))
        {
            throw new InvalidOperationException("open failed");
        }
        return _dst.Length;
    }
}

[Config(typeof(PortConfig))]
public class WireguardHandshakeBench
{
    private sealed class Tun : IDevice
    {
        private readonly ManualResetEventSlim _closed = new();

        public Exception? Read(ReadOnlySpan<Memory<byte>> bufs, Span<int> sizes, int offset, out int n)
        {
            _closed.Wait();
            n = 0;
            return TunErrors.ErrClosed;
        }

        public Exception? Write(ReadOnlySpan<ReadOnlyMemory<byte>> bufs, int offset, out int n)
        {
            n = bufs.Length;
            return null;
        }

        public Exception? MTU(out long mtu)
        {
            mtu = 1420;
            return null;
        }

        public string Name() => "bench0";

        public System.Threading.Channels.ChannelReader<TunEvent> Events() => System.Threading.Channels.Channel.CreateUnbounded<TunEvent>().Reader;

        public Exception? Close()
        {
            _closed.Set();
            return null;
        }

        public int BatchSize() => 1;
    }

    private sealed class Bind : IBind
    {
        public Exception? Open(ushort port, out ReceiveFunc[] fns, out ushort actualPort)
        {
            fns = [];
            actualPort = 1;
            return null;
        }

        public Exception? Close() => null;

        public Exception? SetMark(uint mark) => null;

        public Exception? Send(ReadOnlySpan<ReadOnlyMemory<byte>> bufs, IEndpoint ep) => null;

        public IEndpoint ParseEndpoint(string s) => new StdNetEndpoint(default);

        public int BatchSize() => 1;
    }

    private WgDevice _dev = null!;
    private Peer _peer = null!;
    private readonly byte[] _packet = new byte[Noise.MessageInitiationSize];
    private readonly byte[] _out = new byte[32];
    private readonly byte[] _t0 = new byte[32];
    private readonly byte[] _t1 = new byte[32];
    private readonly byte[] _t2 = new byte[32];
    private byte[] _scalar = [];
    private byte[] _point = [];

    private static byte[] Pub(byte[] priv)
    {
        byte[] pub = new byte[32];
        X25519.ScalarBaseMult(pub, priv);
        return pub;
    }

    [GlobalSetup]
    public void Setup()
    {
        _dev = new WgDevice(new Tun(), new Bind(), null, new DeviceOptions { Workers = 1 });
        byte[] peerPub = Pub(WireguardTransportBench.Key(100));
        if (_dev.IpcSet($"private_key={Convert.ToHexStringLower(WireguardTransportBench.Key(1))}\npublic_key={Convert.ToHexStringLower(peerPub)}\n") is { } err)
        {
            throw err;
        }
        _peer = _dev.LookupPeer(NoisePublicKey.From(peerPub))!;
        _scalar = WireguardTransportBench.Key(9);
        _point = Pub(WireguardTransportBench.Key(10));
    }

    [GlobalCleanup]
    public void Cleanup() => _dev.Close();

    [Benchmark(Description = "Wireguard/Initiation")]
    public byte Initiation()
    {
        if (_dev.CreateMessageInitiation(_peer, _packet) is { } err)
        {
            throw err;
        }
        return _packet[0];
    }

    [Benchmark(Description = "Wireguard/X25519")]
    public byte ScalarMult()
    {
        X25519.ScalarMult(_out, _scalar, _point);
        return _out[0];
    }

    [Benchmark(Description = "Wireguard/KDF3")]
    public byte KDF3()
    {
        WgCrypto.KDF3(_t0, _t1, _t2, _scalar, _point);
        return _t2[0];
    }
}
