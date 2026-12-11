// Benchmarks of the C#-only HTTP egress proxy (docs/port/http-proxy.md). The
// Go oracle has no proxy, so there is no Go twin: the baseline is the plain
// stream relay of the NAT forwarder (Go's default for every TCP flow), and
// the proxy runs the same keep-alive request over the same loopback sockets.
// Each operation is one request and its response through the relay.

using System.Net;
using System.Net.Sockets;
using System.Text;
using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Netbackend;
using Gvx.Netbackend.HttpProxy;

namespace Gvx.Benchmarks;

[MemoryDiagnoser]
public class HttpProxyBench
{
    private static readonly byte[] s_request = Encoding.ASCII.GetBytes("GET /api/v1/items?id=7 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: bench/1\r\nAccept: */*\r\n\r\n");
    private static readonly byte[] s_response = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok");

    private Socket _client = null!;
    private Thread _relay = null!;
    private Thread _upstream = null!;
    private TcpListener _upLn = null!;
    private readonly byte[] _buf = new byte[4096];

    private sealed class Dialer(int port) : IEgressDialer
    {
        public GoError? Dial(GoContext ctx, string host, int p, out INetConn? conn)
        {
            var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            s.Connect(IPAddress.Loopback, port);
            conn = new SocketNetConn(s);
            return null;
        }
    }

    private static (Socket Client, Socket Server) Pair()
    {
        using var ln = new TcpListener(IPAddress.Loopback, 0);
        ln.Start();
        var c = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        c.Connect((IPEndPoint)ln.LocalEndpoint);
        Socket s = ln.AcceptSocket();
        s.NoDelay = true;
        return (c, s);
    }

    // An upstream that answers each request head with a fixed response.
    private void StartUpstream()
    {
        _upLn = new TcpListener(IPAddress.Loopback, 0);
        _upLn.Start();
        _upstream = new Thread(() =>
        {
            try
            {
                using Socket s = _upLn.AcceptSocket();
                s.NoDelay = true;
                byte[] b = new byte[4096];
                int have = 0;
                while (true)
                {
                    int n = s.Receive(b, have, b.Length - have, SocketFlags.None);
                    if (n == 0)
                    {
                        return;
                    }
                    have += n;
                    int end;
                    while ((end = b.AsSpan(0, have).IndexOf("\r\n\r\n"u8)) >= 0)
                    {
                        s.Send(s_response);
                        int rest = have - (end + 4);
                        Array.Copy(b, end + 4, b, 0, rest);
                        have = rest;
                    }
                }
            }
            catch (SocketException)
            {
            }
        }) { IsBackground = true };
        _upstream.Start();
    }

    private int Port => ((IPEndPoint)_upLn.LocalEndpoint).Port;

    [GlobalSetup(Target = nameof(StreamRelay))]
    public void SetupRelay()
    {
        StartUpstream();
        (Socket c, Socket s) = Pair();
        _client = c;
        var up = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        up.Connect(IPAddress.Loopback, Port);
        _relay = new Thread(() => NatForwarder.RelayBidirectional(GoContext.Background, new SocketNetConn(s), new SocketNetConn(up), null)) { IsBackground = true };
        _relay.Start();
    }

    [GlobalSetup(Target = nameof(HttpProxyRelay))]
    public void SetupProxy()
    {
        StartUpstream();
        (Socket c, Socket s) = Pair();
        _client = c;
        HttpPolicy.Compile("""{"audit":"none","rules":[{"action":"allow","host":"*.example.com","methods":["GET"],"path":"/api/"}]}"""u8, null, out CompiledHttpPolicy? p);
        var engine = new HttpProxyEngine(new HttpProxyOptions { Policy = p! });
        var flow = new EgressFlow { Destination = GoNetip.ParseAddr("93.184.216.34"), Port = 80, Guest = new SocketNetConn(s), Dialer = new Dialer(Port) };
        _relay = new Thread(() => engine.Serve(GoContext.Background, flow)) { IsBackground = true };
        _relay.Start();
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _client.Dispose();
        _relay.Join(2000);
        _upLn.Stop();
    }

    private void RoundTrip()
    {
        _client.Send(s_request);
        int got = 0;
        while (got < s_response.Length)
        {
            got += _client.Receive(_buf, got, _buf.Length - got, SocketFlags.None);
        }
    }

    [Benchmark(Baseline = true)]
    public void StreamRelay() => RoundTrip();

    [Benchmark]
    public void HttpProxyRelay() => RoundTrip();
}
