// Replays tests/golden/netbe_fwd/fwd.txt (oracle/golden_netbe_fwd.go): the
// port forwarder, its control-socket rules, and auto-publish, driven by host
// clients against a NAT guest stack.

using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Gvx.Errors;
using Gvx.Netbackend;
using Gvx.Tcpip;
using Gvx.Tcpip.Adapters.Gonet;
using Gvx.Tcpip.Network.Ipv4;
using NetStack = Gvx.Tcpip.Stack.Stack;
using TuningValues = Gvx.Tuning.Values;
using TcpListener = Gvx.Tcpip.Adapters.Gonet.TcpListener;

namespace Gvx.Tests;

/// <summary>An in-memory synchronous duplex connection pair, like Go's net.Pipe.</summary>
internal sealed class NetPipe : INetConn
{
    private sealed class Half
    {
        public readonly object Mu = new();
        public byte[]? Data;
        public int Offset;
        public bool Closed;
    }

    private readonly Half _in;
    private readonly Half _out;
    private long _readDeadline;

    private NetPipe(Half @in, Half @out)
    {
        _in = @in;
        _out = @out;
    }

    public static (NetPipe A, NetPipe B) Create()
    {
        var ab = new Half();
        var ba = new Half();
        return (new NetPipe(ba, ab), new NetPipe(ab, ba));
    }

    public EndPoint? RemoteEndPoint => null;

    public GoError? Read(Span<byte> b, out int n)
    {
        n = 0;
        lock (_in.Mu)
        {
            while (_in.Data is null)
            {
                if (_in.Closed)
                {
                    return GoError.EOF;
                }
                long d = Volatile.Read(ref _readDeadline);
                int ms = Timeout.Infinite;
                if (d != 0)
                {
                    long left = (d - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond;
                    if (left <= 0)
                    {
                        return new NetError("read pipe: i/o timeout", true);
                    }
                    ms = (int)left;
                }
                Monitor.Wait(_in.Mu, ms);
            }
            n = Math.Min(b.Length, _in.Data.Length - _in.Offset);
            _in.Data.AsSpan(_in.Offset, n).CopyTo(b);
            _in.Offset += n;
            if (_in.Offset == _in.Data.Length)
            {
                _in.Data = null;
                Monitor.PulseAll(_in.Mu);
            }
            return null;
        }
    }

    public GoError? Write(ReadOnlySpan<byte> b, out int n)
    {
        n = 0;
        lock (_out.Mu)
        {
            while (_out.Data is not null && !_out.Closed)
            {
                Monitor.Wait(_out.Mu);
            }
            if (_out.Closed)
            {
                return NetConns.ErrClosed;
            }
            if (b.Length == 0)
            {
                return null;
            }
            _out.Data = b.ToArray();
            _out.Offset = 0;
            Monitor.PulseAll(_out.Mu);
            while (_out.Data is not null && !_out.Closed)
            {
                Monitor.Wait(_out.Mu);
            }
            n = _out.Data is null ? b.Length : _out.Offset;
            return _out.Data is null ? null : NetConns.ErrClosed;
        }
    }

    public GoError? Close()
    {
        foreach (Half h in new[] { _in, _out })
        {
            lock (h.Mu)
            {
                h.Closed = true;
                Monitor.PulseAll(h.Mu);
            }
        }
        return null;
    }

    public GoError? CloseWrite() => NetConns.ErrUnsupported;

    public GoError? SetReadDeadline(DateTime t)
    {
        Volatile.Write(ref _readDeadline, t == default ? 0 : t.ToUniversalTime().Ticks);
        lock (_in.Mu)
        {
            Monitor.PulseAll(_in.Mu);
        }
        return null;
    }

    public GoError? SetWriteDeadline(DateTime t) => null;
}

public sealed class NetbackendFwdGoldenTests
{
    private static string Err(GoError? e) => e is null ? "ok" : "err " + GoText.Quote(e.Message);

    private sealed class FakeListener(INetListener inner, int port) : INetListener
    {
        public EndPoint? Addr => new IPEndPoint(IPAddress.Loopback, port);

        public GoError? Accept(out INetConn? conn) => inner.Accept(out conn);

        public GoError? Close() => inner.Close();
    }

    private sealed class World(string dir)
    {
        public readonly string Dir = dir;
        public readonly Lock Mu = new();
        public readonly Dictionary<int, int> Actual = [];
        public readonly HashSet<int> FakePorts = [];

        public (ListenFunc Tcp, ListenPacketFunc Udp) Hooks(Action<string> record) => (
            (string network, string addr, out INetListener? ln) =>
            {
                record("bind " + network + " " + addr);
                return ListenTCP(network, addr, out ln);
            },
            (string network, string addr, out IUdpPacketConn? pc) =>
            {
                record("bind " + network + " " + addr);
                GoNet.SplitHostPort(addr, out string host, out _, out _);
                return HostSockets.ListenUDP("udp4", DnsConfig.JoinHostPort(host, "0"), out pc);
            });

        private GoError? ListenTCP(string network, string addr, out INetListener? ln)
        {
            ln = null;
            GoNet.SplitHostPort(addr, out string host, out string ps, out _);
            int port = int.Parse(ps, CultureInfo.InvariantCulture);
            if (port == 7000)
            {
                return new GoError("scripted bind failure");
            }
            GoError? err = HostSockets.ListenTCP("tcp4", DnsConfig.JoinHostPort(host, "0"), out INetListener? real);
            if (err is not null)
            {
                return err;
            }
            int got = ((IPEndPoint)real!.Addr!).Port;
            lock (Mu)
            {
                if (port == 0)
                {
                    Actual[got] = got;
                    ln = real;
                    return null;
                }
                Actual[port] = got;
                FakePorts.Add(port);
            }
            ln = new FakeListener(real, port);
            return null;
        }

        public string RuleText(PortForwardRule r, bool isStatic)
        {
            string hp = r.HostPort.ToString(CultureInfo.InvariantCulture);
            lock (Mu)
            {
                if (r.HostPort != 0 && (isStatic || !FakePorts.Contains(r.HostPort)))
                {
                    hp = "*";
                }
            }
            return $"{r.Proto} {r.HostIP}:{hp} {r.GuestIP}:{r.GuestPort} hs={GoText.Quote(HostSocketText(r.HostSocket))} gs={GoText.Quote(r.GuestSocket)}";
        }

        // The host socket relative to the scenario directory. The golden was
        // joined with Linux filepath ("$D/a.sock"); Path.Combine joins with
        // the host separator, which Go's filepath.Join does too.
        private string HostSocketText(string hs)
        {
            string s = hs.Replace(Dir, "$D", StringComparison.Ordinal);
            return Path.DirectorySeparatorChar == '/' ? s : s.Replace("$D" + Path.DirectorySeparatorChar, "$D/", StringComparison.Ordinal);
        }

        public (bool Unix, EndPoint Ep) HostAddr(PortForwardRule r)
        {
            if (r.HostSocket.Length != 0)
            {
                return (true, new UnixDomainSocketEndPoint(r.HostSocket));
            }
            int p;
            lock (Mu)
            {
                if (!Actual.TryGetValue(r.HostPort, out p))
                {
                    p = r.HostPort;
                }
            }
            return (false, new IPEndPoint(IPAddress.Parse(r.HostIP), p));
        }
    }

    private static readonly HashSet<string> s_heads = ["glisten", "gclose", "gunix", "client", "qclient", "gudp", "uclient", "bind", "dynadd", "remove", "removeall", "list", "close"];

    private static bool IsHead(string line)
    {
        string[] f = line.Split(' ');
        if (!s_heads.Contains(f[0]))
        {
            return false;
        }
        if (f[0] is "client" or "uclient")
        {
            return f[1] == "none" || int.TryParse(f[1], out _);
        }
        return true;
    }

    [Fact]
    public void Fwd()
    {
        string[] lines = Golden.Lines("netbe_fwd", "fwd.txt");
        int i = 0;
        while (i < lines.Length)
        {
            i = Scenario(lines, i);
        }
    }

    private static NATPolicy Policy(string json)
    {
        Assert.Null(NatPolicy.ParseNATPolicy(Encoding.UTF8.GetBytes(json), out NATPolicyConfig cfg));
        Assert.Null(NatPolicy.CompileNATPolicy(cfg, out CompiledNATPolicy? compiled));
        return new NATPolicy(compiled, default);
    }

    private static int Scenario(string[] lines, int i)
    {
        string head = lines[i++];
        string[] f = head.Split(' ', 4);
        bool auto = f[2] == "auto=true";
        string policyJson = f[3]["policy=".Length..];
        string dir = Directory.CreateTempSubdirectory("nbf").FullName;
        var world = new World(dir);
        var output = new List<string>();
        try
        {
            Assert.Null(NatForwarder.NewNATStack(new NATConfig
            {
                DialContext = (GoContext _, string _, string _, out INetConn? c) =>
                {
                    c = null;
                    return new GoError("no host network");
                },
                DNSServers = ["192.0.2.53:53"],
            }, out NetStack? s, out NatForwarder? nf));
            var pf = new PortForwarder(default(TuningValues).Set("net.forward.guest_dial_window", "300ms"));
            NATPolicy? pfPolicy = policyJson.Length != 0 ? Policy(policyJson) : null;
            if (pfPolicy is not null)
            {
                pf.SetNATPolicy(pfPolicy);
            }
            bool guestUnix = false;
            var gate = new Lock();
            var accepted = new BlockingCollection<(string Id, object Conn)>();
            pf.SetGuestUnixDialer((GoContext _, string p, out INetConn? conn) =>
            {
                conn = null;
                bool up;
                lock (gate)
                {
                    up = guestUnix;
                }
                if (p == "/run/gone.sock")
                {
                    return PortForwarder.ErrGuestUnixUnavailable;
                }
                if (p == "/run/g.sock" && up)
                {
                    (NetPipe a, NetPipe b) = NetPipe.Create();
                    accepted.Add(("unix", b));
                    conn = a;
                    return null;
                }
                return new GoError("connection refused");
            });

            PortForwardRule[] all =
            [
                new(Proto: "tcp", HostIP: "127.0.0.1", GuestPort: 8080),
                new(Proto: "tcp", GuestPort: 9090),
                new(Proto: "udp", HostIP: "127.0.0.1", GuestPort: 5353),
                new(Proto: "tcp", GuestPort: 8080, HostSocket: Path.Combine(dir, "a.sock")),
                new(Proto: "unix", HostIP: "127.0.0.1", GuestSocket: "/run/g.sock"),
                new(Proto: "unix", HostIP: "127.0.0.1", GuestSocket: "/run/gone.sock"),
                new(Proto: "tcp", HostIP: "127.0.0.1", GuestIP: "127.0.0.1", GuestPort: 7000),
                new(Proto: "tcp", GuestPort: 1, GuestSocket: "/run/x.sock"),
            ];
            string pre = lines[i];
            string picks = pre["prebind [".Length..pre.IndexOf(']', StringComparison.Ordinal)];
            var rules = new List<PortForwardRule>();
            foreach (string pk in picks.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            {
                rules.Add(all[int.Parse(pk, CultureInfo.InvariantCulture)]);
            }
            output.Add($"prebind [{picks}] -> {Err(pf.PreBind(rules))}");
            ListRules(world, pf, output);

            var events = new BlockingCollection<string>();
            if (auto)
            {
                (ListenFunc at, ListenPacketFunc au) = world.Hooks(events.Add);
                pf.EnableDynamicLoopback(new DynamicForwardOptions
                {
                    ListenTCP = at,
                    ListenUDP = au,
                    PollInterval = 20_000_000,
                    OnPublish = (rule, added) => events.Add($"publish {world.RuleText(rule, false)} added={(added ? "true" : "false")}"),
                    OnBindError = (proto, port, err) => events.Add($"binderror {proto} {port} {err.Message}"),
                });
            }
            pf.Start(s!);

            var listeners = new SortedDictionary<int, TcpListener>();
            var listenerPorts = new Dictionary<int, ushort>();
            int nextListener = 0;
            int sentinel = 0;
            TcpListener? sentinelLn = null;
            var udpSocks = new Dictionary<ushort, UdpConn>();
            var udpGot = new BlockingCollection<string>();

            TcpListener Listen(int id, string addr, ushort port)
            {
                var fa = new FullAddress { Port = port };
                if (addr.Length != 0)
                {
                    fa.Addr = Address.AddrFrom4(GoNetip.ParseAddr(addr).As4());
                }
                TcpListener ln = Gonet.ListenTCP(s!, fa, Ipv4.ProtocolNumber);
                new Thread(() =>
                {
                    while (true)
                    {
                        TcpConn c;
                        try
                        {
                            c = ln.Accept();
                        }
                        catch (Exception e) when (e is IOException or ObjectDisposedException)
                        {
                            return;
                        }
                        accepted.Add(("L" + id.ToString(CultureInfo.InvariantCulture), c));
                    }
                })
                { IsBackground = true }.Start();
                return ln;
            }

            void SyncAuto(List<string> o)
            {
                if (!auto)
                {
                    return;
                }
                sentinelLn?.Close();
                sentinel++;
                ushort port = (ushort)(30000 + sentinel);
                sentinelLn = Listen(-1, "", port);
                string want = $"publish tcp 127.0.0.1:{port} 10.0.2.15:{port} hs=\"\" gs=\"\" added=true";
                var got = new List<string>();
                while (true)
                {
                    if (!events.TryTake(out string? e, 30_000))
                    {
                        got.Add("sync timeout");
                        break;
                    }
                    got.Add(e);
                    if (e == want)
                    {
                        break;
                    }
                }
                got.Sort(string.CompareOrdinal);
                foreach (string e in got)
                {
                    o.Add("event " + e.Replace(port.ToString(CultureInfo.InvariantCulture), "SENTINEL", StringComparison.Ordinal));
                }
            }
            SyncAuto(output);
            Assert.Equal(string.Join('\n', lines[i..(i + output.Count)]), string.Join('\n', output));
            i += output.Count;

            void Client(List<string> o, PortForwardRule rule, Action? before, Action? after)
            {
                (bool unix, EndPoint ep) = world.HostAddr(rule);
                before?.Invoke();
                Socket c = unix ? new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified) : new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    c.Connect(ep);
                }
                catch (SocketException e)
                {
                    o.Add("dial err " + GoText.Quote(e.Message));
                    after?.Invoke();
                    c.Dispose();
                    return;
                }
                using (c)
                {
                    var got = new BlockingCollection<string>();
                    new Thread(() =>
                    {
                        c.ReceiveTimeout = 30_000;
                        byte[] b = new byte[5];
                        int n = 0;
                        try
                        {
                            while (n < 5)
                            {
                                int m = c.Receive(b, n, 5 - n, SocketFlags.None);
                                if (m == 0)
                                {
                                    got.Add($"closed n={n} err {(n == 0 ? "\"EOF\"" : "\"unexpected EOF\"")}");
                                    return;
                                }
                                n += m;
                            }
                        }
                        catch (SocketException e)
                        {
                            got.Add($"closed n={n} err {GoText.Quote(e.Message)}");
                            return;
                        }
                        got.Add("read " + Encoding.ASCII.GetString(b));
                    })
                    { IsBackground = true }.Start();
                    after?.Invoke();
                    string? who = null;
                    object? gconn = null;
                    while (true)
                    {
                        if (accepted.TryTake(out (string Id, object Conn) a, 5))
                        {
                            who = a.Id;
                            gconn = a.Conn;
                            object gc = gconn;
                            new Thread(() =>
                            {
                                try
                                {
                                    if (gc is TcpConn t)
                                    {
                                        t.Write("hello"u8);
                                    }
                                    else
                                    {
                                        ((NetPipe)gc).Write("hello"u8, out _);
                                    }
                                }
                                catch (IOException)
                                {
                                }
                            })
                            { IsBackground = true }.Start();
                            continue;
                        }
                        if (!got.TryTake(out string? res, 5))
                        {
                            continue;
                        }
                        if (gconn is null)
                        {
                            o.Add("client -> " + res);
                            return;
                        }
                        new Thread(() =>
                        {
                            try
                            {
                                c.Send("world"u8);
                            }
                            catch (Exception e) when (e is SocketException or ObjectDisposedException)
                            {
                            }
                        })
                        { IsBackground = true }.Start();
                        byte[] back = new byte[5];
                        string rerr = "ok";
                        string remote = "-";
                        if (gconn is TcpConn tc)
                        {
                            tc.SetReadDeadline(DateTime.UtcNow.AddSeconds(30));
                            try
                            {
                                tc.ReadExactly(back);
                            }
                            catch (Exception e) when (e is IOException or EndOfStreamException)
                            {
                                rerr = "err " + GoText.Quote(e.Message);
                            }
                            remote = tc.RemoteEndPoint?.Address.ToString() ?? "-";
                            tc.Close();
                        }
                        else
                        {
                            var np = (NetPipe)gconn;
                            np.SetReadDeadline(DateTime.UtcNow.AddSeconds(30));
                            GoError? e = np.ReadFull(back, out _);
                            rerr = Err(e);
                            np.Close();
                        }
                        o.Add($"client -> accepted {who} from {remote} {res} back={GoText.Quote(Encoding.ASCII.GetString(back))} {rerr}");
                        return;
                    }
                }
            }

            List<PortForwardRule> StreamRules() => [.. pf.BoundRulesWithSource().Where(b => b.Rule.Proto != "udp").Select(b => b.Rule)];

            while (true)
            {
                int start = i;
                string line = lines[i++];
                // Binds print before their dynadd line, so they open its block.
                bool inBinds = line.StartsWith("bind ", StringComparison.Ordinal);
                while (i < lines.Length && !lines[i].StartsWith("end ", StringComparison.Ordinal))
                {
                    if (inBinds && (lines[i].StartsWith("bind ", StringComparison.Ordinal) || lines[i].StartsWith("dynadd ", StringComparison.Ordinal)))
                    {
                        inBinds = !lines[i].StartsWith("dynadd ", StringComparison.Ordinal);
                        i++;
                        continue;
                    }
                    if (IsHead(lines[i]))
                    {
                        break;
                    }
                    i++;
                }
                string[] block = lines[start..i];
                output = [];
                string[] g = line.Split(' ');
                switch (g[0])
                {
                    case "glisten":
                    {
                        int id = int.Parse(g[1][1..], CultureInfo.InvariantCulture);
                        string addr = g[2].Trim('"');
                        ushort port = ushort.Parse(g[3], CultureInfo.InvariantCulture);
                        nextListener = id + 1;
                        try
                        {
                            TcpListener ln = Listen(id, addr, port);
                            output.Add($"glisten L{id} {g[2]} {port} -> ok");
                            listeners[id] = ln;
                            listenerPorts[id] = port;
                            SyncAuto(output);
                        }
                        catch (IOException e)
                        {
                            output.Add($"glisten L{id} {g[2]} {port} -> err {GoText.Quote(e.Message)}");
                        }
                        break;
                    }
                    case "gclose":
                    {
                        int id = int.Parse(g[1][1..], CultureInfo.InvariantCulture);
                        listeners[id].Close();
                        listeners.Remove(id);
                        listenerPorts.Remove(id);
                        output.Add(line);
                        SyncAuto(output);
                        break;
                    }
                    case "gunix":
                        lock (gate)
                        {
                            guestUnix = g[1] == "true";
                        }
                        output.Add(line);
                        break;
                    case "client":
                    case "qclient":
                    {
                        output.Add(line);
                        if (g[1] == "none")
                        {
                            break;
                        }
                        List<PortForwardRule> sr = StreamRules();
                        PortForwardRule rule = sr[int.Parse(g[1], CultureInfo.InvariantCulture)];
                        Assert.Equal(line, $"{g[0]} {g[1]} {world.RuleText(rule, true)}");
                        // As the oracle: 300 ms when no guest socket could take the client, 30 s otherwise.
                        bool reachable;
                        if (rule.GuestSocket.Length != 0)
                        {
                            lock (gate)
                            {
                                reachable = guestUnix && rule.GuestSocket == "/run/g.sock";
                            }
                        }
                        else
                        {
                            reachable = listenerPorts.Values.Contains(rule.GuestPort) || (sentinelLn is not null && rule.GuestPort == 30000 + sentinel);
                        }
                        pf.SetGuestDialWindow(reachable ? 30_000_000_000 : 300_000_000);
                        if (g[0] == "client")
                        {
                            Client(output, rule, null, null);
                        }
                        else
                        {
                            Client(output, rule, pf.QuiesceForSave, () => pf.ResumeAfterSave());
                        }
                        break;
                    }
                    case "gudp":
                    {
                        output.Add(line);
                        if (g[1] == "close")
                        {
                            ushort cp = ushort.Parse(g[2], CultureInfo.InvariantCulture);
                            udpSocks[cp].Close();
                            udpSocks.Remove(cp);
                            break;
                        }
                        ushort port = ushort.Parse(g[1], CultureInfo.InvariantCulture);
                        UdpConn uc = Gonet.DialUDP(s!, new FullAddress { Port = port }, null, Ipv4.ProtocolNumber);
                        udpSocks[port] = uc;
                        new Thread(() =>
                        {
                            byte[] b = new byte[65535];
                            while (true)
                            {
                                int n;
                                IPEndPoint? from;
                                try
                                {
                                    n = uc.ReadFrom(b, out from);
                                }
                                catch (Exception e) when (e is IOException or ObjectDisposedException)
                                {
                                    return;
                                }
                                byte[] msg = b.AsSpan(0, n).ToArray();
                                try
                                {
                                    uc.WriteTo((byte[])[.. "re:"u8, .. msg], from);
                                }
                                catch (IOException)
                                {
                                }
                                udpGot.Add($"G{port} {GoText.Quote(Encoding.Latin1.GetString(msg))} from {from!.Address}");
                            }
                        })
                        { IsBackground = true }.Start();
                        break;
                    }
                    case "uclient":
                    {
                        output.Add(line);
                        if (g[1] == "none")
                        {
                            break;
                        }
                        List<PortForwardRule> ur = [.. pf.BoundRulesWithSource().Where(b => b.Rule.Proto == "udp").Select(b => b.Rule)];
                        PortForwardRule rule = ur[int.Parse(g[1], CultureInfo.InvariantCulture)];
                        string msg = g[^1];
                        Assert.Equal(line, $"uclient {g[1]} {world.RuleText(rule, true)} {msg}");
                        if (!udpSocks.ContainsKey(rule.GuestPort))
                        {
                            output.Add("uclient skip");
                            break;
                        }
                        (_, EndPoint ep) = world.HostAddr(rule);
                        using var c = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                        c.Connect(ep);
                        c.Send(Encoding.ASCII.GetBytes(msg));
                        // As the oracle: 3 s for a datagram the ingress policy drops, 30 s otherwise.
                        int uwait = pfPolicy.Allows(new NATPolicyFlow(NATPolicyDirection.Ingress, 17, GoNetip.ParseAddr("10.0.2.15"), GoNetip.ParseAddr("127.0.0.1"), default, rule.GuestPort, true)) ? 30_000 : 3000;
                        output.Add(udpGot.TryTake(out string? gotMsg, uwait) ? "uclient guest " + gotMsg : "uclient guest timeout");
                        c.ReceiveTimeout = uwait;
                        byte[] b = new byte[100];
                        try
                        {
                            int n = c.Receive(b);
                            output.Add($"uclient reply {GoText.Quote(Encoding.Latin1.GetString(b, 0, n))} ok");
                        }
                        catch (SocketException e) when (e.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock)
                        {
                            output.Add("uclient reply timeout");
                        }
                        break;
                    }
                    case "bind":
                    case "dynadd":
                    {
                        string dl = block.First(l => l.StartsWith("dynadd [", StringComparison.Ordinal));
                        string texts = dl["dynadd [".Length..dl.IndexOf(']', StringComparison.Ordinal)];
                        bool replace = dl.Contains("] replace=true", StringComparison.Ordinal);
                        var batch = new List<PortForwardRule>();
                        foreach (string t in texts.Split(' '))
                        {
                            string[] p = t.Split('/', 5);
                            batch.Add(new PortForwardRule(Proto: p[0], HostIP: p[1], HostPort: ushort.Parse(p[2], CultureInfo.InvariantCulture), GuestPort: ushort.Parse(p[3], CultureInfo.InvariantCulture), GuestSocket: p[4]));
                        }
                        var binds = new List<string>();
                        (ListenFunc dt, ListenPacketFunc du) = world.Hooks(binds.Add);
                        GoError? err = pf.AddDynamicRules(batch, replace, dt, du, out PortForwardRule[] bound);
                        output.AddRange(binds);
                        output.Add($"dynadd [{texts}] replace={(replace ? "true" : "false")} -> [{string.Join("; ", bound.Select(b => world.RuleText(b, false)))}] {Err(err)}");
                        SyncAuto(output);
                        break;
                    }
                    case "remove":
                    {
                        string[] q = g[1].Split('/');
                        var query = new PortForwardRule(Proto: q[0], HostPort: ushort.Parse(q[1], CultureInfo.InvariantCulture), GuestPort: ushort.Parse(q[2], CultureInfo.InvariantCulture));
                        bool force = g[2] == "force=true";
                        GoError? err = pf.RemoveRule(query, force, out BoundPortRule[] removed);
                        List<string> rt = [.. removed.Select(b => b.Source + " " + world.RuleText(b.Rule, b.Source == "static"))];
                        rt.Sort(string.CompareOrdinal);
                        output.Add($"remove {g[1]} {g[2]} -> [{string.Join("; ", rt)}] {Err(err)}");
                        SyncAuto(output);
                        break;
                    }
                    case "removeall":
                    {
                        BoundPortRule[] removed = pf.RemoveAllDynamic();
                        output.Add($"removeall [{string.Join("; ", removed.Select(b => world.RuleText(b.Rule, false)))}]");
                        SyncAuto(output);
                        break;
                    }
                    case "list":
                        output.Add("list");
                        ListRules(world, pf, output);
                        break;
                    case "close":
                    {
                        foreach (TcpListener l in listeners.Values)
                        {
                            l.Close();
                        }
                        sentinelLn?.Close();
                        foreach (UdpConn u in udpSocks.Values)
                        {
                            u.Close();
                        }
                        output.Add($"close {Err(pf.Close())}");
                        nf!.Close();
                        s!.Close();
                        Assert.Equal(string.Join('\n', block), string.Join('\n', output));
                        Assert.StartsWith("end ", lines[i]);
                        return i + 1;
                    }
                    default:
                        throw new InvalidOperationException("unknown line " + line);
                }
                Assert.Equal(string.Join('\n', block), string.Join('\n', output));
            }
        }
        finally
        {
            try
            {
                Directory.Delete(dir, true);
            }
            catch (IOException)
            {
            }
        }
    }

    private static void ListRules(World world, PortForwarder pf, List<string> output)
    {
        BoundPortRule[] rules = pf.BoundRulesWithSource();
        for (int k = 0; k < rules.Length; k++)
        {
            output.Add($"rule {k} {rules[k].Source} {world.RuleText(rules[k].Rule, rules[k].Source == "static")}");
        }
    }
}
