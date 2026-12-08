using BenchmarkDotNet.Attributes;
using Gvx.Tcpip;
using Gvx.Tcpip.Adapters.Gonet;
using Gvx.Tcpip.Link.Pipe;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Stack;
using Gvx.Tcpip.Transport.Tcp;
using Gvx.Tcpip.Transport.Udp;
using H = Gvx.Tcpip.Header.Header;
using StackT = Gvx.Tcpip.Stack.Stack;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Benchmarks;

// Twin of oracle/bench_gonet_test.go.

[Config(typeof(PortConfig))]
public class GonetBench
{
    private static readonly Address[] s_addrs = [Address.AddrFrom4(10, 0, 0, 1), Address.AddrFrom4(10, 0, 0, 2)];
    private readonly StackT[] _stacks = new StackT[2];
    private UdpConn _a = null!;
    private UdpConn _c = null!;
    private readonly byte[] _msg = new byte[512];
    private readonly byte[] _buf = new byte[2048];

    [GlobalSetup]
    public void Setup()
    {
        (Gvx.Tcpip.Link.Pipe.Endpoint l0, Gvx.Tcpip.Link.Pipe.Endpoint l1) = Pipe.New(default, default, 65536);
        ILinkEndpoint[] links = [l0, l1];
        for (int side = 0; side < 2; side++)
        {
            var s = StackT.New(new Gvx.Tcpip.Stack.Options
            {
                NetworkProtocols = [Ipv4.NewProtocol],
                TransportProtocols = [Tcp.NewProtocol, Udp.NewProtocol],
            });
            Check(s.CreateNIC((NICID)1, links[side]));
            Address addr = s_addrs[side];
            Check(s.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = H.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(addr, 24) }, default));
            s.SetRouteTable([new TcpipRoute { Destination = new AddressWithPrefix(addr, 24).Subnet(), NIC = (NICID)1 }]);
            _stacks[side] = s;
        }
        _a = Gonet.DialUDP(_stacks[0], new FullAddress { Addr = s_addrs[0], Port = 7000 }, new FullAddress { Addr = s_addrs[1], Port = 7001 }, H.IPv4ProtocolNumber);
        _c = Gonet.DialUDP(_stacks[1], new FullAddress { Addr = s_addrs[1], Port = 7001 }, new FullAddress { Addr = s_addrs[0], Port = 7000 }, H.IPv4ProtocolNumber);
    }

    private static void Check(object? err)
    {
        if (err is not null)
        {
            throw new InvalidOperationException(err.ToString());
        }
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _a.Close();
        _c.Close();
        foreach (StackT s in _stacks)
        {
            s.Close();
        }
    }

    [Benchmark(Description = "Gonet/UDPWriteRead")]
    public int UDPWriteRead()
    {
        _a.Write(_msg);
        return _c.Read(_buf);
    }
}
