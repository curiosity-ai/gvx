// Differential tests for pkg/tcpip/adapters/gonet, replaying
// tests/golden/gonet/scenarios.txt from oracle/gonet_golden_test.go. The
// oracle runs in a synctest bubble; here a manual clock drives the stacks
// and the deadlines. Each blocking operation runs on its own thread, and
// Settle waits until the TCP processors are idle and every running
// operation has either finished or sleeps with no pending wakeup.

using System.Diagnostics;
using System.Globalization;
using System.Net;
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
using TcpListenerG = Gvx.Tcpip.Adapters.Gonet.TcpListener;

namespace Gvx.Tests;

public sealed class GonetGoldenTests
{
    private static readonly Address[] s_addrs = [Address.AddrFrom4(10, 0, 0, 1), Address.AddrFrom4(10, 0, 0, 2)];

    private static int I(string s) => int.Parse(s, CultureInfo.InvariantCulture);

    private static long L(string s) => long.Parse(s, CultureInfo.InvariantCulture);

    private static string S(long v) => v.ToString(CultureInfo.InvariantCulture);

    private static string Hash(ReadOnlySpan<byte> b) => TcpTests.Fnv(b).ToString("x8", CultureInfo.InvariantCulture);

    private static byte[] Payload(int n, byte seed)
    {
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++)
        {
            b[i] = (byte)((byte)(i * 7) + seed);
        }
        return b;
    }

    /// <summary>Go's gnErr: the error text, with " [timeout]" for timeouts.</summary>
    private static string Err(Exception e) => e is GonetException { Timeout: true } ? e.Message + " [timeout]" : e.Message;

    private static string A(string? s) => s ?? "<nil>";

    private static string EndPointString(IPEndPoint? ep) => ep is null ? "<nil>" : ep.ToString();

    /// <summary>An operation on its own thread (gnOp).</summary>
    private sealed class Op
    {
        public int Id;
        public Thread Thread = null!;
        public volatile bool Done;
        public string Res = "";
        public Func<bool> Parked = () => false;
        public Action? Finish;
    }

    private sealed class World
    {
        public readonly TcpTestClock Clock = new(0);
        public readonly StackT[] Stacks = new StackT[2];
        public readonly TcpConn?[] Conns = new TcpConn?[6];
        public readonly TcpListenerG?[] Lns = new TcpListenerG?[3];
        public readonly UdpConn?[] Udps = new UdpConn?[4];
        public readonly int[] USide = new int[4];
        public readonly List<Op> Pending = [];
        public readonly List<string> Out = [];
        public int NextID;

        /// <summary>
        /// Waits until both stacks are idle at once: each stack's processors
        /// drain and stop, and no stack queued work for another meanwhile.
        /// Quiescing the stacks one after the other is not enough, since the
        /// second can queue an ACK for the first.
        /// </summary>
        public void Quiesce()
        {
            while (true)
            {
                foreach (StackT s in Stacks)
                {
                    TcpProtocol.FromStack(s).Dispatcher.Pause();
                }
                bool empty = Stacks.All(s => Processors(s).All(p => p.EpQ.Empty()));
                foreach (StackT s in Stacks)
                {
                    TcpProtocol.FromStack(s).Dispatcher.Resume();
                }
                if (empty)
                {
                    return;
                }
            }
        }

        private static readonly System.Reflection.FieldInfo s_processors =
            typeof(Dispatcher).GetField("_processors", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!;

        private static Processor[] Processors(StackT s) => (Processor[])s_processors.GetValue(TcpProtocol.FromStack(s).Dispatcher)!;

        private bool Stable(IEnumerable<Op> ops) => ops.All(o => o.Done || o.Parked());

        /// <summary>Waits until the stacks are idle and every running operation is done or parked (synctest.Wait).</summary>
        public void Settle(IEnumerable<Op> extra)
        {
            var sw = Stopwatch.StartNew();
            List<Op> ops = [.. Pending, .. extra];
            while (true)
            {
                Quiesce();
                if (Stable(ops))
                {
                    // Parked threads cannot wake without stack activity or a
                    // timer, so a second idle check confirms the state.
                    Quiesce();
                    if (Stable(ops))
                    {
                        return;
                    }
                }
                if (sw.ElapsedMilliseconds > 20000)
                {
                    throw new TimeoutException("operations did not settle");
                }
                Thread.Sleep(1);
            }
        }

        public void Settle() => Settle([]);

        /// <summary>Reports finished pending operations in id order (flush).</summary>
        public void Flush()
        {
            Settle();
            foreach (Op op in Pending.ToList())
            {
                if (!op.Done)
                {
                    continue;
                }
                op.Thread.Join();
                Out.Add($" done {op.Id} {op.Res}");
                op.Finish?.Invoke();
                Pending.Remove(op);
            }
        }

        public void Now(string line, string res)
        {
            Out.Add($"{line} => {res}");
            Flush();
        }

        public void Start(string line, Func<string> f, Func<bool> parked, Action? finish)
        {
            var op = new Op { Id = NextID++, Parked = parked, Finish = finish };
            op.Thread = new Thread(() =>
            {
                try
                {
                    op.Res = f();
                }
                catch (Exception e)
                {
                    op.Res = "unexpected " + e;
                }
                op.Done = true;
            })
            { IsBackground = true };
            op.Thread.Start();
            Settle([op]);
            if (op.Done)
            {
                op.Thread.Join();
                Out.Add($"{line} => {op.Res}");
                finish?.Invoke();
            }
            else
            {
                Out.Add($"{line} => pending {op.Id}");
                Pending.Add(op);
            }
            Flush();
        }
    }

    private static StackT NewStack(IClock clock, int side, ulong seed, ILinkEndpoint link)
    {
        var s = StackT.New(new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols = [Ipv4.NewProtocol],
            TransportProtocols = [Tcp.NewProtocolWithProcessors("reno", null, 1), Udp.NewProtocol],
            Clock = clock,
            RandSource = new SplitMixSource(seed * 2 + (ulong)side),
            SecureRNG = new IpTestReader(seed * 2 + (ulong)side + 1000),
        });
        Assert.Null(s.CreateNIC((NICID)1, link));
        Address addr = s_addrs[side];
        Assert.Null(s.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = H.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(addr, 24) }, default));
        s.SetRouteTable([new TcpipRoute { Destination = new AddressWithPrefix(addr, 24).Subnet(), NIC = (NICID)1 }]);
        // As in the oracle: results must not depend on how writes are cut
        // into segments (see oracle/gonet_golden_test.go).
        Assert.Null(s.SetTransportProtocolOption(Tcp.ProtocolNumber, new TCPReceiveBufferSizeRangeOption { Min = 4096, Default = 4 << 20, Max = 4 << 20 }));
        Assert.Null(s.SetTransportProtocolOption(Tcp.ProtocolNumber, new TCPDelayedACKEnabled { Value = false }));
        Assert.Null(s.SetTransportProtocolOption(Tcp.ProtocolNumber, new TCPSendBufferSizeRangeOption { Min = 4096, Default = 16384, Max = 16384 }));
        Assert.Null(s.SetTransportProtocolOption(Tcp.ProtocolNumber, new TCPModerateReceiveBufferOption { Value = false }));
        return s;
    }

    private static DateTime DeadlineTime(World w, long d) => d == 0 ? default : w.Clock.Now().AddTicks(d / 100);

    private static bool IsParked(Waker? wk) => wk is { IsParked: true };

    private static void Exec(World w, string line)
    {
        string[] f = line.Split(' ');
        switch (f[0])
        {
            case "listen":
            {
                int l = I(f[1]), side = I(f[2]), port = I(f[3]);
                try
                {
                    TcpListenerG ln = Gonet.ListenTCP(w.Stacks[side], new FullAddress { NIC = (NICID)1, Addr = s_addrs[side], Port = (ushort)port }, H.IPv4ProtocolNumber);
                    w.Lns[l] = ln;
                    w.Now(line, "ok " + A(ln.AddrString()));
                }
                catch (IOException e)
                {
                    w.Now(line, "err " + Err(e));
                }
                return;
            }
            case "dial":
            {
                int c = I(f[1]), side = I(f[2]), port = I(f[3]), bind = I(f[4]);
                TcpConn? conn = null;
                w.Start(line, () =>
                {
                    var remote = new FullAddress { Addr = s_addrs[1 - side], Port = (ushort)port };
                    try
                    {
                        conn = bind != 0
                            ? Gonet.DialTCPWithBind(w.Stacks[side], new FullAddress { Addr = s_addrs[side], Port = (ushort)bind }, remote, H.IPv4ProtocolNumber)
                            : Gonet.DialTCP(w.Stacks[side], remote, H.IPv4ProtocolNumber);
                    }
                    catch (IOException e)
                    {
                        return "err " + Err(e);
                    }
                    return $"ok {A(conn.LocalAddrString())} {A(conn.RemoteAddrString())}";
                }, () => false, () => w.Conns[c] = conn);
                return;
            }
            case "accept":
            {
                int c = I(f[1]);
                TcpListenerG ln = w.Lns[I(f[2])]!;
                TcpConn? conn = null;
                w.Start(line, () =>
                {
                    try
                    {
                        conn = ln.Accept();
                    }
                    catch (IOException e)
                    {
                        return "err " + Err(e);
                    }
                    catch (OperationCanceledException e)
                    {
                        return "err " + e.Message;
                    }
                    return $"ok {A(conn.LocalAddrString())} {A(conn.RemoteAddrString())}";
                }, () => IsParked(ln.AcceptWaker), () =>
                {
                    if (conn is not null)
                    {
                        w.Conns[c] = conn;
                    }
                });
                return;
            }
            case "write":
            {
                TcpConn conn = w.Conns[I(f[1])]!;
                byte[] p = Payload(I(f[2]), (byte)I(f[3]));
                w.Start(line, () =>
                {
                    try
                    {
                        conn.Write(p.AsMemory());
                        return $"{p.Length} nil";
                    }
                    catch (GonetException e)
                    {
                        return $"{S(e.BytesTransferred)} {Err(e)}";
                    }
                }, () => IsParked(conn.WriteWaker), null);
                return;
            }
            case "read":
            {
                TcpConn conn = w.Conns[I(f[1])]!;
                byte[] b = new byte[I(f[2])];
                w.Start(line, () =>
                {
                    try
                    {
                        int k = conn.Read(b.AsMemory());
                        return k == 0 ? $"0 {Hash([])} EOF" : $"{k} {Hash(b.AsSpan(0, k))} nil";
                    }
                    catch (GonetException e)
                    {
                        return $"0 {Hash([])} {Err(e)}";
                    }
                }, () => IsParked(conn.ReadWaker), null);
                return;
            }
            case "dl":
            {
                TcpConn conn = w.Conns[I(f[1])]!;
                DateTime t = DeadlineTime(w, L(f[3]));
                switch (I(f[2]))
                {
                    case 0:
                        conn.SetReadDeadline(t);
                        break;
                    case 1:
                        conn.SetWriteDeadline(t);
                        break;
                    default:
                        conn.SetDeadline(t);
                        break;
                }
                w.Now(line, "ok");
                return;
            }
            case "close":
            {
                int c = I(f[1]);
                TcpConn conn = w.Conns[c]!;
                string res = "nil";
                try
                {
                    switch (I(f[2]))
                    {
                        case 0:
                            conn.CloseRead();
                            break;
                        case 1:
                            conn.CloseWrite();
                            break;
                        default:
                            conn.Dispose();
                            w.Conns[c] = null;
                            break;
                    }
                }
                catch (GonetException e)
                {
                    res = Err(e);
                }
                w.Now(line, res);
                return;
            }
            case "addr":
            {
                TcpConn conn = w.Conns[I(f[1])]!;
                w.Now(line, $"{A(conn.LocalAddrString())} {A(conn.RemoteAddrString())}");
                return;
            }
            case "lclose":
            {
                int l = I(f[1]);
                TcpListenerG ln = w.Lns[l]!;
                if (f[2] == "0")
                {
                    ln.Shutdown();
                }
                else
                {
                    ln.Close();
                    w.Lns[l] = null;
                }
                w.Now(line, A(ln.AddrString()));
                return;
            }
            case "udp":
            {
                int u = I(f[1]), side = I(f[2]), lport = I(f[3]), rport = I(f[4]);
                FullAddress? laddr = lport != 0 ? new FullAddress { Addr = s_addrs[side], Port = (ushort)lport } : null;
                FullAddress? raddr = rport != 0 ? new FullAddress { Addr = s_addrs[1 - side], Port = (ushort)rport } : null;
                try
                {
                    UdpConn uc = Gonet.DialUDP(w.Stacks[side], laddr, raddr, H.IPv4ProtocolNumber);
                    w.Udps[u] = uc;
                    w.USide[u] = side;
                    w.Now(line, $"ok {A(uc.LocalAddrString())} {A(uc.RemoteAddrString())}");
                }
                catch (IOException e)
                {
                    w.Now(line, "err " + Err(e));
                }
                return;
            }
            case "uwrite":
            {
                int u = I(f[1]);
                UdpConn uc = w.Udps[u]!;
                byte[] p = Payload(I(f[2]), (byte)I(f[3]));
                int to = I(f[4]);
                IPEndPoint? dst = to != 0 ? new IPEndPoint(new IPAddress(s_addrs[1 - w.USide[u]].AsSlice()), to) : null;
                w.Start(line, () =>
                {
                    try
                    {
                        int k = dst is null ? uc.Write(p) : uc.WriteTo(p, dst);
                        return $"{k} nil";
                    }
                    catch (GonetException e)
                    {
                        return $"{S(e.BytesTransferred)} {Err(e)}";
                    }
                }, () => IsParked(uc.WriteWaker), null);
                return;
            }
            case "uread":
            {
                UdpConn uc = w.Udps[I(f[1])]!;
                byte[] b = new byte[I(f[2])];
                w.Start(line, () =>
                {
                    try
                    {
                        int k = uc.ReadFrom(b.AsMemory(), out IPEndPoint? from);
                        return $"{k} {Hash(b.AsSpan(0, k))} {EndPointString(from)} nil";
                    }
                    catch (EndOfStreamException)
                    {
                        return $"0 {Hash([])} <nil> EOF";
                    }
                    catch (GonetException e)
                    {
                        return $"0 {Hash([])} <nil> {Err(e)}";
                    }
                }, () => IsParked(uc.ReadWaker), null);
                return;
            }
            case "udl":
            {
                UdpConn uc = w.Udps[I(f[1])]!;
                DateTime t = DeadlineTime(w, L(f[3]));
                switch (I(f[2]))
                {
                    case 0:
                        uc.SetReadDeadline(t);
                        break;
                    case 1:
                        uc.SetWriteDeadline(t);
                        break;
                    default:
                        uc.SetDeadline(t);
                        break;
                }
                w.Now(line, "ok");
                return;
            }
            case "uclose":
            {
                int u = I(f[1]);
                w.Udps[u]!.Close();
                w.Udps[u] = null;
                w.Now(line, "nil");
                return;
            }
            case "adv":
                w.Clock.Advance(L(f[1]), w.Settle);
                w.Now(line, "ok");
                return;
            case "closeall":
                foreach (TcpConn? c in w.Conns)
                {
                    c?.Dispose();
                }
                foreach (UdpConn? u in w.Udps)
                {
                    u?.Close();
                }
                foreach (TcpListenerG? l in w.Lns)
                {
                    l?.Shutdown();
                    l?.Close();
                }
                w.Now(line, "ok");
                return;
            default:
                throw new InvalidDataException(line);
        }
    }

    [Fact]
    public void ScenariosMatchGo()
    {
        string[] lines = Golden.Lines("gonet", "scenarios.txt");
        Assert.True(lines.Length > 1000);
        World? w = null;
        int li = 0;
        while (li < lines.Length)
        {
            string line = lines[li++];
            if (line.StartsWith("scenario ", StringComparison.Ordinal))
            {
                ulong seed = ulong.Parse(line.Split(' ')[2], CultureInfo.InvariantCulture);
                w = new World();
                (Gvx.Tcpip.Link.Pipe.Endpoint l0, Gvx.Tcpip.Link.Pipe.Endpoint l1) = Pipe.New(default, default, 1500);
                w.Stacks[0] = NewStack(w.Clock, 0, seed, l0);
                w.Stacks[1] = NewStack(w.Clock, 1, seed, l1);
                continue;
            }
            if (line.StartsWith("end ", StringComparison.Ordinal))
            {
                Assert.Equal(line, $"end {w!.Pending.Count}");
                foreach (StackT s in w.Stacks)
                {
                    s.Close();
                    s.Wait();
                }
                continue;
            }
            Assert.False(line.StartsWith(' '), $"unexpected completion line {li}: {line}");
            int sep = line.IndexOf(" => ", StringComparison.Ordinal);
            w!.Out.Clear();
            Exec(w, line[..sep]);
            // The op line, then its completion lines.
            for (int k = 0; k < w.Out.Count; k++)
            {
                string want = k == 0 ? line : lines[li++];
                Assert.True(want == w.Out[k], $"line {li}: want {want}\n got {w.Out[k]}\n all: {string.Join(" | ", w.Out)}");
            }
            Assert.False(li < lines.Length && lines[li].StartsWith(" done ", StringComparison.Ordinal), $"line {li + 1}: missing completion {(li < lines.Length ? lines[li] : "")}");
        }
    }

    [Fact]
    public void TcpReadWriteDoNotAllocate()
    {
        // Packets queue on the links and move only in Pump, so the measured
        // calls include gonet and the endpoint but not packet delivery.
        var p = new TcpAllocationTests.Pair();
        var lq = new Gvx.Waiter.Queue();
        Assert.Null(p.Stacks[1].NewEndpoint(Tcp.ProtocolNumber, H.IPv4ProtocolNumber, lq, out IEndpoint? l));
        Assert.Null(l!.Bind(new FullAddress { Addr = TcpAllocationTests.AddrB, Port = 80 }));
        Assert.Null(l.Listen(8));
        var cq = new Gvx.Waiter.Queue();
        Assert.Null(p.Stacks[0].NewEndpoint(Tcp.ProtocolNumber, H.IPv4ProtocolNumber, cq, out IEndpoint? c));
        Assert.IsType<ErrConnectStarted>(c!.Connect(new FullAddress { Addr = TcpAllocationTests.AddrB, Port = 80 }));
        p.Pump();
        Assert.Null(l.Accept(out _, out IEndpoint? srv, out Gvx.Waiter.Queue? sq));
        var client = new TcpConn(p.Stacks[0].Clock(), cq, c);
        var server = new TcpConn(p.Stacks[1].Clock(), sq!, srv!);
        byte[] data = new byte[1000];
        byte[] buf = new byte[1000];
        const int rounds = 300;
        (long Write, long Read) Window(int count)
        {
            long writeBytes = 0, readBytes = 0;
            for (int i = 0; i < count; i++)
            {
                long before = Alloc.Now;
                client.Write(data.AsMemory());
                long after = Alloc.Now;
                p.Pump();
                long before2 = Alloc.Now;
                int n = server.Read(buf.AsMemory());
                long after2 = Alloc.Now;
                Assert.Equal(data.Length, n);
                p.Pump();
                writeBytes += after - before;
                readBytes += after2 - before2;
            }
            return (writeBytes / count, readBytes / count);
        }
        Window(1500);
        (long bestWrite, long bestRead) = Alloc.MinWindows(() => Window(rounds));
        Assert.Equal(0, bestWrite);
        Assert.Equal(0, bestRead);
        c.Abort();
        srv!.Abort();
        l.Close();
        foreach (StackT s in p.Stacks)
        {
            s.Close();
        }
    }

    private static StackT[] RealStacks(uint mtu)
    {
        IClock clock = StdClock.NewStdClock();
        (Gvx.Tcpip.Link.Pipe.Endpoint l0, Gvx.Tcpip.Link.Pipe.Endpoint l1) = Pipe.New(default, default, mtu);
        return [NewStack(clock, 0, 3, l0), NewStack(clock, 1, 3, l1)];
    }

    [Fact]
    public void WriteTimesOutWhileBlocked()
    {
        StackT[] ss = RealStacks(1500);
        // A small receive buffer, so an unread connection stops the writer.
        Assert.Null(ss[1].SetTransportProtocolOption(Tcp.ProtocolNumber, new TCPReceiveBufferSizeRangeOption { Min = 4096, Default = 16384, Max = 16384 }));
        TcpListenerG ln = Gonet.ListenTCP(ss[1], new FullAddress { NIC = (NICID)1, Addr = s_addrs[1], Port = 80 }, H.IPv4ProtocolNumber);
        TcpConn? server = null;
        var t = new Thread(() => server = ln.Accept());
        t.Start();
        TcpConn client = Gonet.DialTCP(ss[0], new FullAddress { Addr = s_addrs[1], Port = 80 }, H.IPv4ProtocolNumber);
        t.Join();
        // Block the writer first, then arm the deadline. A deadline armed
        // before the write can expire before any byte is queued when the
        // host is loaded (a blocking GC or a descheduled thread), and the
        // write then fails at its first check with nothing transferred.
        byte[] big = new byte[1 << 20];
        Exception? thrown = null;
        var writer = new Thread(() =>
        {
            try
            {
                client.Write(big.AsMemory());
            }
            catch (Exception ex)
            {
                thrown = ex;
            }
        });
        writer.Start();
        var parkedBy = DateTime.UtcNow.AddSeconds(60);
        while (!IsParked(client.WriteWaker))
        {
            Assert.True(DateTime.UtcNow < parkedBy, "the writer did not block");
            Thread.Sleep(1);
        }
        // The blocked write waits on the current cancel channel, which a
        // deadline set from no deadline keeps and closes, as in Go.
        client.SetWriteDeadline(DateTime.UtcNow.AddMilliseconds(50));
        writer.Join();
        GonetException e = Assert.IsType<GonetException>(thrown);
        Assert.True(e.Timeout);
        Assert.InRange(e.BytesTransferred, 1, big.Length - 1);
        Assert.Equal($"write tcp {client.LocalAddrString()}->10.0.0.2:80: i/o timeout", e.Message);
        // An expired deadline fails at once; clearing it allows writes again.
        Assert.Throws<GonetException>(() => client.Write(new byte[1]));
        client.SetWriteDeadline(default);
        client.Dispose();
        server!.Dispose();
        // After Shutdown the endpoint is no longer listening, as in Go.
        ln.Shutdown();
        Assert.Equal("accept tcp 10.0.0.2:80: endpoint is in invalid state", Assert.Throws<GonetException>(() => ln.Accept()).Message);
        ln.Close();
        foreach (StackT s in ss)
        {
            s.Close();
        }
    }

    [Fact]
    public void DialHonorsCancellation()
    {
        StackT[] ss = RealStacks(1500);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() => Gonet.DialContextTCP(ss[0], new FullAddress { Addr = s_addrs[1], Port = 80 }, H.IPv4ProtocolNumber, cts.Token));
        GonetException e = Assert.Throws<GonetException>(() => Gonet.DialTCP(ss[0], new FullAddress { Addr = s_addrs[1], Port = 81 }, H.IPv4ProtocolNumber));
        Assert.Equal("connect tcp 10.0.0.2:81: connection was refused", e.Message);
        foreach (StackT s in ss)
        {
            s.Close();
        }
    }

    [Fact]
    public void UdpWriteReadDoNotAllocateInGonet()
    {
        StackT[] ss = RealStacks(65536);
        UdpConn a = Gonet.DialUDP(ss[0], new FullAddress { Addr = s_addrs[0], Port = 7000 }, new FullAddress { Addr = s_addrs[1], Port = 7001 }, H.IPv4ProtocolNumber);
        UdpConn c = Gonet.DialUDP(ss[1], new FullAddress { Addr = s_addrs[1], Port = 7001 }, null, H.IPv4ProtocolNumber);
        byte[] msg = new byte[100];
        byte[] buf = new byte[200];
        for (int i = 0; i < 2000; i++)
        {
            a.Write(msg);
            Assert.Equal(msg.Length, c.Read(buf));
        }
        // Writes go through the pipe link, which allocates packets, so only
        // reads of queued datagrams are measured.
        long allocated = Alloc.MinWindows(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                a.Write(msg);
            }
            return Alloc.Bytes(() =>
            {
                for (int i = 0; i < 100; i++)
                {
                    c.Read(buf);
                }
            });
        });
        a.Close();
        c.Close();
        foreach (StackT s in ss)
        {
            s.Close();
        }
        Assert.True(allocated == 0, $"allocated {allocated} bytes");
    }
}
