// Allocation checks for the tcpip and tcpip/header hot paths benchmarked in
// bench/Gvx.Benchmarks/TcpipBench.cs.
using Gvx.Tcpip;
using Gvx.Tcpip.Header;

namespace Gvx.Tests;

public class TcpipAllocationTests
{
    private static readonly byte[] TsOptions = [1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2];
    private static readonly byte[] SynOptions = [2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2, 1, 3, 3, 7];

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        Address v4a = Address.AddrFrom4(192, 168, 1, 254), v4b = Address.AddrFrom4(192, 168, 1, 254);
        byte[] raw6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0x01, 0, 0, 0, 0, 0xab, 0xcd];
        Address v6a = Address.AddrFrom16(raw6), v6b = Address.AddrFrom16(raw6);
        Subnet s4 = new AddressWithPrefix(v4a, 20).Subnet();
        Subnet s6 = new AddressWithPrefix(v6a, 56).Subnet();
        var ipf = new IPv4Fields
        {
            TOS = 0x10,
            TotalLength = 40,
            ID = 1,
            TTL = 64,
            Protocol = (byte)Header.TCPProtocolNumber,
            SrcAddr = v4a,
            DstAddr = v4b,
        };
        var tcpf = new TCPFields
        {
            SrcPort = 443,
            DstPort = 1234,
            SeqNum = 7,
            AckNum = 9,
            DataOffset = Header.TCPMinimumSize,
            Flags = Header.TCPFlagAck,
            WindowSize = 100,
        };
        byte[] pkt = new byte[40];

        ulong acc = Run(v4a, v4b, v6a, v6b, s4, s6, ipf, tcpf, pkt);
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 1000; i++)
        {
            acc += Run(v4a, v4b, v6a, v6b, s4, s6, ipf, tcpf, pkt);
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        Assert.Equal(0, allocated);
        Assert.NotEqual(0UL, acc);
    }

    private static ulong Run(Address v4a, Address v4b, Address v6a, Address v6b, Subnet s4, Subnet s6, in IPv4Fields ipf, in TCPFields tcpf, byte[] pkt)
    {
        ulong acc = 0;
        acc += v4a.Equal(v4b) ? 1UL : 0;
        acc += v6a.Equal(v6b) ? 1UL : 0;
        acc += s4.Contains(v4b) ? 1UL : 0;
        acc += s6.Contains(v6b) ? 1UL : 0;

        var ip = new IPv4(pkt);
        ip.Encode(ipf);
        ip.SetChecksum((ushort)~ip.CalculateChecksum());
        acc += ip.IsValid(pkt.Length) && ip.IsChecksumValid() ? 1UL : 0;
        acc += (ulong)ip.SourceAddress().Len();

        var tcp = new TCP(pkt.AsSpan(Header.IPv4MinimumSize));
        tcp.Encode(tcpf);
        acc += tcp.SequenceNumber() + tcp.AckNumber() + tcp.WindowSize();

        TCPOptions o = Header.ParseTCPOptions(TsOptions);
        acc += o.TSVal + o.TSEcr;
        TCPSynOptions so = Header.ParseSynOptions(SynOptions, true);
        acc += so.MSS;

        acc += Header.PseudoHeaderChecksum(Header.TCPProtocolNumber, v4a, v4b, 20);
        acc += Header.PseudoHeaderChecksum(Header.TCPProtocolNumber, v6a, v6b, 20);
        return acc;
    }
}
