// C# twins of BenchmarkTcpipPorts, BenchmarkTcpipTSOffset, and
// BenchmarkTcpipIPv6Iter in oracle/bench_tcpip_ext_test.go.
using BenchmarkDotNet.Attributes;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Internal.Tcp;
using Gvx.Tcpip.Ports;
using Gvx.Time;

namespace Gvx.Benchmarks;

/// <summary>Yields 0, 1, 2, ... forever, like the Go countingReader.</summary>
internal sealed class CountingStream : Stream
{
    private byte _n;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int Read(Span<byte> buffer)
    {
        for (int i = 0; i < buffer.Length; i++)
        {
            buffer[i] = _n++;
        }
        return buffer.Length;
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

[Config(typeof(PortConfig))]
public class TcpipExtBench
{
    private static readonly NetworkProtocolNumber[] Both = [(NetworkProtocolNumber)0x800, (NetworkProtocolNumber)0x86dd];
    private static readonly NetworkProtocolNumber[] V4 = [(NetworkProtocolNumber)0x800];

    private PortManager _pmSpecific = null!;
    private PortManager _pmEphemeral = null!;
    private Rand.RNG _rng;
    private Reservation _specific;
    private Reservation _ephemeral;
    private byte[] _payload = [];
    private MonotonicTime _now;
    private ulong _sink;

    private static PortManager NewPortManager()
    {
        PortManager pm = PortManager.NewPortManager();
        for (int i = 0; i < 32; i++)
        {
            var res = new Reservation
            {
                Networks = Both,
                Transport = (TransportProtocolNumber)6,
                Addr = Address.AddrFrom4(10, 0, 0, (byte)i),
                Port = (ushort)(20000 + i),
            };
            if (pm.ReservePort(new Rand.RNG(new CountingStream()), res, null, out _) is { } err)
            {
                throw new InvalidOperationException(err.ToString());
            }
        }
        return pm;
    }

    [GlobalSetup]
    public void Setup()
    {
        _pmSpecific = NewPortManager();
        _pmEphemeral = NewPortManager();
        _rng = new Rand.RNG(new CountingStream());
        _specific = new Reservation { Networks = Both, Transport = (TransportProtocolNumber)6, Addr = Address.AddrFrom4(10, 0, 0, 200), Port = 8080 };
        _ephemeral = new Reservation { Networks = V4, Transport = (TransportProtocolNumber)17, Addr = Address.AddrFrom4(10, 0, 0, 200) };
        _payload = [44, 0, 5, 2, 0, 0, 1, 0, 6, 0, 0, 1, 0xde, 0xad, 0xbe, 0xef, .. new byte[64]];
        _now = default(MonotonicTime).Add(new Duration(987654321000));
    }

    [Benchmark(Description = "TcpipPorts/ReserveRelease")]
    public ushort ReserveRelease()
    {
        _pmSpecific.ReservePort(_rng, _specific, null, out ushort p);
        _pmSpecific.ReleasePort(_specific);
        return p;
    }

    [Benchmark(Description = "TcpipPorts/ReserveEphemeral")]
    public ushort ReserveEphemeral()
    {
        _pmEphemeral.ReservePort(_rng, _ephemeral, null, out ushort p);
        Reservation r = _ephemeral;
        r.Port = p;
        _pmEphemeral.ReleasePort(r);
        return p;
    }

    [Benchmark(Description = "TcpipTSOffset")]
    public ulong TSOffsetBench()
    {
        TSOffset o = TSOffset.NewTSOffset(12345);
        _sink += o.TSVal(_now);
        _sink += (ulong)o.Elapsed(_now, (uint)_sink).Nanoseconds();
        return _sink;
    }

    [Benchmark(Description = "TcpipIPv6Iter/Buffer")]
    public ulong IPv6IterBuffer()
    {
        ulong n = 0;
        IPv6PayloadIterator it = Header.MakeIPv6PayloadIterator(IPv6ExtensionHeaderIdentifier.IPv6HopByHopOptionsExtHdrIdentifier, Gvx.Buffer.MakeWithData(_payload));
        while (true)
        {
            if (it.Next(out IPv6PayloadHeader? h, out bool done) is not null || done)
            {
                break;
            }
            n++;
            h!.Release();
        }
        it.Release();
        return n;
    }
}
