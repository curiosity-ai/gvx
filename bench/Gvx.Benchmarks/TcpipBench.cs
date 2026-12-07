// C# twins of BenchmarkTcpip in oracle/bench_tcpip_test.go.
using BenchmarkDotNet.Attributes;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class TcpipBench
{
    private static readonly byte[] SynOptions = [2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2, 1, 3, 3, 7];
    private static readonly byte[] EstOptions = [1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2];

    private Address _v4a, _v4b, _v6a, _v6b;
    private Subnet _s4, _s6;
    private IPv4Fields _ipf;
    private TCPFields _tcpf;
    private byte[] _ipEnc = [];
    private byte[] _ipPkt = [];
    private byte[] _tcpEnc = [];
    private byte[] _tcpPkt = [];

    [GlobalSetup]
    public void Setup()
    {
        _v4a = Address.AddrFrom4(192, 168, 1, 254);
        _v4b = Address.AddrFrom4(192, 168, 1, 254);
        byte[] v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0x01, 0, 0, 0, 0, 0xab, 0xcd];
        _v6a = Address.AddrFrom16(v6);
        _v6b = Address.AddrFrom16(v6);
        _s4 = new AddressWithPrefix(_v4a, 20).Subnet();
        _s6 = new AddressWithPrefix(_v6a, 56).Subnet();
        _ipf = new IPv4Fields
        {
            TOS = 0x10,
            TotalLength = 1500,
            ID = 0x1234,
            Flags = Header.IPv4FlagDontFragment,
            TTL = 64,
            Protocol = (byte)Header.TCPProtocolNumber,
            SrcAddr = Address.AddrFrom4(10, 0, 0, 1),
            DstAddr = Address.AddrFrom4(10, 0, 0, 2),
        };
        _tcpf = new TCPFields
        {
            SrcPort = 443,
            DstPort = 51234,
            SeqNum = 0x01020304,
            AckNum = 0x0a0b0c0d,
            DataOffset = Header.TCPMinimumSize + 20,
            Flags = Header.TCPFlagAck | Header.TCPFlagPsh,
            WindowSize = 65535,
        };
        _ipEnc = new byte[Header.IPv4MinimumSize];
        _ipPkt = new byte[1500];
        var ip = new IPv4(_ipPkt);
        ip.Encode(_ipf);
        ip.SetChecksum((ushort)~ip.CalculateChecksum());
        _tcpEnc = new byte[Header.TCPMinimumSize + SynOptions.Length];
        _tcpPkt = new byte[Header.TCPMinimumSize + SynOptions.Length];
        new TCP(_tcpPkt).Encode(_tcpf);
        SynOptions.CopyTo(_tcpPkt.AsSpan(Header.TCPMinimumSize));
    }

    [Benchmark(Description = "Tcpip/Address/StringV4")]
    public int StringV4() => _v4a.ToString().Length;

    [Benchmark(Description = "Tcpip/Address/StringV6")]
    public int StringV6() => _v6a.ToString().Length;

    [Benchmark(Description = "Tcpip/Address/Equal")]
    public int Equal() => (_v6a.Equal(_v6b) ? 1 : 0) + (_v4a.Equal(_v4b) ? 1 : 0);

    [Benchmark(Description = "Tcpip/Subnet/Contains")]
    public int Contains() => (_s4.Contains(_v4b) ? 1 : 0) + (_s6.Contains(_v6b) ? 1 : 0);

    [Benchmark(Description = "Tcpip/IPv4/Encode")]
    public byte IPv4Encode()
    {
        var ip = new IPv4(_ipEnc);
        ip.Encode(_ipf);
        ip.SetChecksum((ushort)~ip.CalculateChecksum());
        return _ipEnc[10];
    }

    [Benchmark(Description = "Tcpip/IPv4/Parse")]
    public ulong IPv4Parse()
    {
        var ip = new IPv4(_ipPkt);
        if (ip.IsValid(_ipPkt.Length) && ip.IsChecksumValid())
        {
            Address src = ip.SourceAddress(), dst = ip.DestinationAddress();
            return (ulong)ip.TotalLength() + ip.TTL() + ip.Protocol() + ip.ID() + (ulong)src.Len() + (ulong)dst.Len();
        }
        return 0;
    }

    [Benchmark(Description = "Tcpip/TCP/Encode")]
    public byte TcpEncode()
    {
        new TCP(_tcpEnc).Encode(_tcpf);
        SynOptions.CopyTo(_tcpEnc.AsSpan(Header.TCPMinimumSize));
        return _tcpEnc[13];
    }

    [Benchmark(Description = "Tcpip/TCP/Parse")]
    public ulong TcpParse()
    {
        var t = new TCP(_tcpPkt);
        return (ulong)t.SourcePort() + t.DestinationPort() + t.SequenceNumber() + t.AckNumber() +
            t.DataOffset() + t.Flags().Value + t.WindowSize() + t.Checksum() + (ulong)t.Options().Length;
    }

    [Benchmark(Description = "Tcpip/TCP/ParseOptions")]
    public ulong ParseOptions()
    {
        TCPOptions o = Header.ParseTCPOptions(EstOptions);
        return (ulong)o.TSVal + o.TSEcr;
    }

    [Benchmark(Description = "Tcpip/TCP/ParseSynOptions")]
    public ulong ParseSynOptions()
    {
        TCPSynOptions o = Header.ParseSynOptions(SynOptions, true);
        return (ulong)o.MSS + (ulong)o.WS + o.TSVal;
    }

    [Benchmark(Description = "Tcpip/PseudoHeaderChecksum/v4")]
    public ushort PseudoV4() => Header.PseudoHeaderChecksum(Header.TCPProtocolNumber, _v4a, _v4b, 1480);

    [Benchmark(Description = "Tcpip/PseudoHeaderChecksum/v6")]
    public ushort PseudoV6() => Header.PseudoHeaderChecksum(Header.TCPProtocolNumber, _v6a, _v6b, 1460);
}
