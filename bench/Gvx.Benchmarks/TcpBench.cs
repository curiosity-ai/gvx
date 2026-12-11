// C# twins of oracle/bench_tcp_test.go: bulk transfer, a request and
// response on an established connection, and connection setup and teardown
// between two stacks.

using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Io;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Stack;
using Gvx.Tcpip.Transport.Tcp;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Benchmarks;

/// <summary>A link that hands written packets to a callback (tcpLink).</summary>
internal sealed class TcpBenchLink(Action<byte[]> output) : ILinkEndpoint
{
    public INetworkDispatcher? Disp;

    public uint MTU() => 1500;

    public void SetMTU(uint mtu)
    {
    }

    public ushort MaxHeaderLength() => 0;

    public LinkAddress LinkAddress() => default;

    public void SetLinkAddress(LinkAddress addr)
    {
    }

    public LinkEndpointCapabilities Capabilities() => LinkEndpointCapabilities.CapabilityNone;

    public void Attach(INetworkDispatcher? dispatcher) => Disp = dispatcher;

    public bool IsAttached() => Disp is not null;

    public void Wait()
    {
    }

    public ARPHardwareType ARPHardwareType() => Gvx.Tcpip.Header.ARPHardwareType.ARPHardwareNone;

    public void AddHeader(PacketBuffer pkt)
    {
    }

    public bool ParseHeader(PacketBuffer pkt) => true;

    public void Close()
    {
    }

    public void SetOnCloseAction(Action? action)
    {
    }

    public Error? WritePackets(PacketBufferList pkts, out long n)
    {
        foreach (PacketBuffer p in pkts.AsSlice())
        {
            View v = p.ToView();
            output(v.AsSlice().ToArray());
            v.Release();
        }
        n = pkts.Len();
        return null;
    }
}

/// <summary>A writer that drops what it gets (bytes.Buffer, reset before each read).</summary>
internal sealed class TcpBenchSink : IWriter
{
    public Errno Write(ReadOnlySpan<byte> p, out int n)
    {
        n = p.Length;
        return Errno.NOERRNO;
    }
}

/// <summary>Two stacks joined by a wire that the pump drains (tcpBenchPair).</summary>
internal sealed class TcpBenchPair
{
    private static readonly Address AddrA = Address.AddrFrom4(10, 0, 0, 1);
    internal static readonly Address AddrB = Address.AddrFrom4(10, 0, 0, 2);

    internal readonly Stack[] Stacks = new Stack[2];
    private readonly TcpBenchLink[] _links = new TcpBenchLink[2];
    private readonly List<byte[]>[] _wire = [[], []];
    private readonly ResetPayloader _payloader = new();
    private readonly TcpBenchSink _sink = new();
    private readonly List<byte[]> _batch = [];

    internal TcpBenchPair()
    {
        var clock = ManualClock.NewManualClock();
        Address[] addrs = [AddrA, AddrB];
        for (int side = 0; side < 2; side++)
        {
            var s = Stack.New(new Gvx.Tcpip.Stack.Options
            {
                NetworkProtocols = [Ipv4.NewProtocol],
                TransportProtocols = [Tcp.NewProtocol],
                Clock = clock,
                RandSource = new SplitMix((ulong)side + 7),
                SecureRNG = new IpBenchReader((ulong)side + 8),
            });
            List<byte[]> q = _wire[side];
            var l = new TcpBenchLink(q.Add);
            Check(s.CreateNIC((NICID)1, l));
            Check(s.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = H.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(addrs[side], 24) }, default));
            s.SetRouteTable([new TcpipRoute { Destination = new AddressWithPrefix(addrs[side], 24).Subnet(), NIC = (NICID)1 }]);
            Check(s.SetTransportProtocolOption(Tcp.ProtocolNumber, new TCPDelayedACKEnabled { Value = false }));
            Stacks[side] = s;
            _links[side] = l;
        }
    }

    private static void Check(Error? err)
    {
        if (err is not null)
        {
            throw new InvalidOperationException(err.ToString());
        }
    }

    /// <summary>Delivers queued packets until both wires are empty (pump).</summary>
    internal void Pump()
    {
        List<byte[]> batch = _batch;
        while (_wire[0].Count + _wire[1].Count > 0)
        {
            for (int side = 0; side < 2; side++)
            {
                batch.Clear();
                batch.AddRange(_wire[side]);
                _wire[side].Clear();
                foreach (byte[] v in batch)
                {
                    PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(v) });
                    _links[1 - side].Disp!.DeliverNetworkPacket(H.IPv4ProtocolNumber, pkt);
                    pkt.DecRef();
                }
                ITransportProtocol p = Stacks[1 - side].TransportProtocolInstance(Tcp.ProtocolNumber)!;
                p.Pause();
                p.Resume();
            }
        }
    }

    internal void Close()
    {
        foreach (Stack s in Stacks)
        {
            s.Close();
            s.Wait();
        }
    }

    internal IEndpoint Listen()
    {
        Check(Stacks[1].NewEndpoint(Tcp.ProtocolNumber, H.IPv4ProtocolNumber, new Queue(), out IEndpoint? l));
        Check(l!.Bind(new FullAddress { Addr = AddrB, Port = 80 }));
        Check(l.Listen(64));
        return l;
    }

    internal (IEndpoint Client, IEndpoint Server) Connect(IEndpoint listener)
    {
        Check(Stacks[0].NewEndpoint(Tcp.ProtocolNumber, H.IPv4ProtocolNumber, new Queue(), out IEndpoint? c));
        Error? err = c!.Connect(new FullAddress { Addr = AddrB, Port = 80 });
        if (err is not null and not ErrConnectStarted)
        {
            throw new InvalidOperationException(err.ToString());
        }
        Pump();
        IEndpoint? srv = null;
        while (srv is null)
        {
            if (listener.Accept(out _, out srv, out _) is not null)
            {
                Pump();
            }
        }
        return (c, srv);
    }

    /// <summary>Writes data on w and pumps until r has read all of it (tcpBenchTransfer).</summary>
    internal void Transfer(IEndpoint w, IEndpoint r, byte[] data)
    {
        _payloader.Reset(data);
        long got = 0;
        while (got < data.Length)
        {
            if (_payloader.Len() > 0)
            {
                Error? werr = w.Write(_payloader, default, out _);
                if (werr is not null and not ErrWouldBlock)
                {
                    throw new InvalidOperationException(werr.ToString());
                }
            }
            Pump();
            Error? rerr = r.Read(_sink, default, out ReadResult res);
            if (rerr is not null and not ErrWouldBlock)
            {
                throw new InvalidOperationException(rerr.ToString());
            }
            got += res.Count;
        }
        Pump();
    }
}

[Config(typeof(PortConfig))]
public class TcpBench
{
    private TcpBenchPair _p = null!;
    private IEndpoint _listener = null!;
    private IEndpoint _client = null!;
    private IEndpoint _server = null!;
    private byte[] _bulk = [];
    private byte[] _small = [];

    [GlobalSetup]
    public void Setup()
    {
        _p = new TcpBenchPair();
        _listener = _p.Listen();
        (_client, _server) = _p.Connect(_listener);
        _bulk = Ipv4Bench.Payload(64 << 10);
        _small = Ipv4Bench.Payload(1024);
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _client.Abort();
        _server.Abort();
        _listener.Close();
        _p.Close();
    }

    [Benchmark(Description = "TcpBulk/64KiB")]
    public void Bulk() => _p.Transfer(_client, _server, _bulk);

    [Benchmark(Description = "TcpRequestResponse/1KiB")]
    public void RequestResponse()
    {
        _p.Transfer(_client, _server, _small);
        _p.Transfer(_server, _client, _small);
    }

    [Benchmark(Description = "TcpConnect/Setup")]
    public void Connect()
    {
        (IEndpoint c, IEndpoint srv) = _p.Connect(_listener);
        c.Abort();
        _p.Pump();
        srv.Close();
        _p.Pump();
    }
}
