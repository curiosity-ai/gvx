// C# twin of oracle/bench_tcploop_test.go: a writer thread and a reader
// thread stream 1 MiB through one stack over a loopback NIC, with the real
// clock. Segments that arrive while the reader holds its endpoint queue
// until it releases the endpoint.

using BenchmarkDotNet.Attributes;
using Gvx.Sync;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using Gvx.Tcpip.Transport.Tcp;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class TcpLoopBench
{
    private const int Total = 1 << 20;
    private const int Chunk = 16 << 10;

    private Stack _s = null!;
    private IEndpoint _l = null!, _c = null!, _srv = null!;
    private Queue _cwq = null!, _swq = null!;
    private Entry _ow = null!, _ir = null!;
    private Notification _wch = null!, _rch = null!;
    private readonly Notification _start = new();
    private readonly Notification _finished = new();
    private readonly Notification _stop = new();
    private readonly TcpBenchSink _sink = new();
    private Thread? _writer;

    private static void Check(Error? err)
    {
        if (err is not null)
        {
            throw new InvalidOperationException(err.ToString());
        }
    }

    [GlobalSetup]
    public void Setup()
    {
        _s = Stack.New(new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols = [Gvx.Tcpip.Network.Ipv4.Ipv4.NewProtocol],
            TransportProtocols = [Tcp.NewProtocol],
            HandleLocal = true,
        });
        Address addr = Address.AddrFrom4([127, 0, 0, 1]);
        Check(_s.CreateNIC((NICID)1, Gvx.Tcpip.Link.Loopback.Loopback.New()));
        Check(_s.AddProtocolAddress((NICID)1, new ProtocolAddress
        {
            Protocol = Gvx.Tcpip.Network.Ipv4.Ipv4.ProtocolNumber,
            AddressWithPrefix = new AddressWithPrefix(addr, 8),
        }, default));
        _s.SetRouteTable([new TcpipRoute { Destination = new AddressWithPrefix(addr, 8).Subnet(), NIC = (NICID)1 }]);

        var lwq = new Queue();
        Check(_s.NewEndpoint(Tcp.ProtocolNumber, H.IPv4ProtocolNumber, lwq, out IEndpoint? l));
        _l = l!;
        Check(_l.Bind(new FullAddress { Addr = addr, Port = 80 }));
        Check(_l.Listen(8));
        Entry le = Entry.NewChannelEntry(EventMask.ReadableEvents, out Notification lch);
        lwq.EventRegister(le);
        _cwq = new Queue();
        Check(_s.NewEndpoint(Tcp.ProtocolNumber, H.IPv4ProtocolNumber, _cwq, out IEndpoint? c));
        _c = c!;
        Error? cerr = _c.Connect(new FullAddress { Addr = addr, Port = 80 });
        if (cerr is not null and not ErrConnectStarted)
        {
            throw new InvalidOperationException(cerr.ToString());
        }
        IEndpoint? srv = null;
        Queue? swq = null;
        while (srv is null)
        {
            if (_l.Accept(out _, out srv, out swq) is not null)
            {
                lch.Receive();
            }
        }
        lwq.EventUnregister(le);
        _srv = srv;
        _swq = swq!;

        byte[] data = Ipv4Bench.Payload(Chunk);
        _ow = Entry.NewChannelEntry(EventMask.WritableEvents, out _wch);
        _swq.EventRegister(_ow);
        _ir = Entry.NewChannelEntry(EventMask.ReadableEvents, out _rch);
        _cwq.EventRegister(_ir);
        _writer = new Thread(() =>
        {
            var rd = new ResetPayloader();
            while (Notification.ReceiveAny(_start, _stop, -1) == 0)
            {
                for (long sent = 0; sent < Total;)
                {
                    rd.Reset(data);
                    while (rd.Len() > 0)
                    {
                        Error? err = _srv.Write(rd, default, out long n);
                        if (err is not null)
                        {
                            if (err is not ErrWouldBlock)
                            {
                                throw new InvalidOperationException(err.ToString());
                            }
                            _wch.Receive();
                            continue;
                        }
                        sent += n;
                    }
                }
                _finished.Notify();
            }
        })
        { IsBackground = true };
        _writer.Start();
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _stop.Notify();
        _writer!.Join();
        _swq.EventUnregister(_ow);
        _cwq.EventUnregister(_ir);
        _srv.Abort();
        _c.Abort();
        _l.Close();
        _s.Close();
        _s.Wait();
    }

    [Benchmark(Description = "TcpLoopback/Stream1MiB")]
    public void Stream1MiB()
    {
        _start.Notify();
        for (long got = 0; got < Total;)
        {
            Error? err = _c.Read(_sink, default, out ReadResult res);
            if (err is not null)
            {
                if (err is not ErrWouldBlock)
                {
                    throw new InvalidOperationException(err.ToString());
                }
                _rch.Receive();
                continue;
            }
            got += res.Count;
        }
        _finished.Receive();
    }
}
