// Differential tests for the pkg/tcpip/link endpoints and for
// transport/internal/network and noop. They replay tests/golden/link from
// oracle/golden_link.go, oracle/dgramshadow and oracle/noopshadow.

using System.Buffers.Binary;
using Gvx.Cpuid;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Link.Qdisc;
using Gvx.Tcpip.Link.Sniffer;
using Gvx.Tcpip.Stack;
using Gvx.Tcpip.Transport.Internal.Network;
using Gvx.Waiter;
using static Gvx.Tests.TcpipGolden;
using ChannelEP = Gvx.Tcpip.Link.Channel.Endpoint;
using ChannelLink = Gvx.Tcpip.Link.Channel.Channel;
using EthernetLink = Gvx.Tcpip.Link.Ethernet.Ethernet;
using FifoLink = Gvx.Tcpip.Link.Qdisc.Fifo.Fifo;
using H = Gvx.Tcpip.Header.Header;
using LoopbackLink = Gvx.Tcpip.Link.Loopback.Loopback;
using MuxedLink = Gvx.Tcpip.Link.Muxed.Muxed;
using NestedEP = Gvx.Tcpip.Link.Nested.Endpoint;
using NetworkEP = Gvx.Tcpip.Transport.Internal.Network.Endpoint;
using NoopLink = Gvx.Tcpip.Transport.Internal.Noop.Noop;
using PacketSocketLink = Gvx.Tcpip.Link.PacketSocket.PacketSocket;
using PipeLink = Gvx.Tcpip.Link.Pipe.Pipe;
using SnifferLink = Gvx.Tcpip.Link.Sniffer.Sniffer;
using StackRoute = Gvx.Tcpip.Stack.Route;
using TcpipRoute = Gvx.Tcpip.Route;
using VethLink = Gvx.Tcpip.Link.Veth.Veth;
using WaitableLink = Gvx.Tcpip.Link.Waitable.Waitable;
using WaiterQueue = Gvx.Waiter.Queue;

namespace Gvx.Tests;

/// <summary>Shared helpers of the link scenarios (the lnk helpers of the oracle).</summary>
internal static class Lnk
{
    public static readonly LinkAddress[] MACs =
    [
        new([2, 0, 0, 0, 0, 1]), new([2, 0, 0, 0, 0, 2]), new([0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
        new([1, 0, 0x5e, 0, 0, 1]), new([0x33, 0x33, 0, 0, 0, 1]), default,
    ];

    public static string Err(Error? e) => e is null ? "nil" : e.GetType().Name;

    public static LinkAddress LA(string hex) => new(Unhex(hex));

    public static string Pkt(PacketBuffer p) =>
        $"{(uint)p.NetworkProtocolNumber}:{(int)p.PktType}:{Hx(p.LinkHeader().Slice())}:{Hx(p.NetworkHeader().Slice())}:{Hx(p.TransportHeader().Slice())}:{Hx(p.Data().AsRange().ToSlice())}";

    public static PacketBuffer NewPkt(NetworkProtocolNumber proto, byte[] payload, LinkAddress src, LinkAddress dst, Address remote)
    {
        PacketBuffer p = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = 32, Payload = Gvx.Buffer.MakeWithData(payload) });
        p.NetworkProtocolNumber = proto;
        p.EgressRoute.LocalLinkAddress = src;
        p.EgressRoute.RemoteLinkAddress = dst;
        p.EgressRoute.RemoteAddress = remote;
        return p;
    }

    public static PacketBuffer Inbound(byte[] frame) =>
        PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(frame) });

    /// <summary>Parses the randPkts spec: proto.payload.src.dst, comma-separated.</summary>
    public static List<PacketBuffer> Pkts(string spec)
    {
        var pkts = new List<PacketBuffer>();
        foreach (string s in spec.Split(','))
        {
            string[] p = s.Split('.');
            pkts.Add(NewPkt((NetworkProtocolNumber)uint.Parse(p[0]), Unhex(p[1]), LA(p[2]), LA(p[3]), default));
        }
        return pkts;
    }

    public static string Props(ILinkEndpoint e)
    {
        string gso = e is IGSOEndpoint g ? $"{g.GSOMaxSize()}/{(int)g.SupportedGSO()}" : "-";
        string arp;
        try
        {
            arp = ((int)e.ARPHardwareType()).ToString();
        }
        catch (InvalidOperationException)
        {
            arp = "panic";
        }
        return $"{e.MTU()} {(ulong)e.Capabilities()} {e.MaxHeaderLength()} {Hx(e.LinkAddress().AsSpan())} {arp} {gso} {B(e.IsAttached())}";
    }

    public static string Write(ILinkWriter e, List<PacketBuffer> pkts)
    {
        PacketBufferList l = default;
        foreach (PacketBuffer p in pkts)
        {
            l.PushBack(p);
        }
        Error? err = e.WritePackets(l, out long n);
        foreach (PacketBuffer p in pkts)
        {
            p.DecRef();
        }
        return $"{n} {Err(err)}";
    }

    public static string ReadAll(ChannelEP c)
    {
        var out_ = new List<string>();
        for (PacketBuffer? p = c.Read(); p is not null; p = c.Read())
        {
            View v = p.ToView();
            out_.Add($"{(uint)p.NetworkProtocolNumber}:{Hx(v.AsSlice())}:{(int)p.GSOOptions.Type}");
            v.Release();
            p.DecRef();
        }
        return out_.Count == 0 ? "-" : string.Join(",", out_);
    }
}

/// <summary>The lnkRec of the oracle; thread-safe so veth deliveries can use it.</summary>
internal sealed class LnkRec : INetworkDispatcher
{
    private readonly List<string> _out = [];

    public void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        lock (_out)
        {
            _out.Add($"N{(uint)protocol}/{Lnk.Pkt(pkt)}");
        }
    }

    public void DeliverLinkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        lock (_out)
        {
            _out.Add($"L{(uint)protocol}/{Lnk.Pkt(pkt)}");
        }
    }

    public string Take()
    {
        lock (_out)
        {
            if (_out.Count == 0)
            {
                return "-";
            }
            string s = string.Join(",", _out);
            _out.Clear();
            return s;
        }
    }

    /// <summary>Waits for n deliveries (vethRec.wait).</summary>
    public string Wait(int n)
    {
        DateTime deadline = DateTime.UtcNow.AddSeconds(10);
        while (true)
        {
            lock (_out)
            {
                if (_out.Count >= n)
                {
                    string s = string.Join(",", _out);
                    _out.Clear();
                    return s;
                }
            }
            if (DateTime.UtcNow > deadline)
            {
                return "<timeout>";
            }
            Thread.Sleep(1);
        }
    }
}

/// <summary>The lnkInjectable of the oracle: a channel that logs InjectOutbound.</summary>
internal sealed class LnkInjectable(ChannelEP c, string name, List<string> log) : IInjectableLinkEndpoint
{
    public Error? InjectOutbound(Address dest, View packet)
    {
        log.Add($"{name}:{dest}:{Hx(packet.AsSlice())}");
        return null;
    }

    public void InjectInbound(NetworkProtocolNumber protocol, PacketBuffer pkt) => c.InjectInbound(protocol, pkt);

    public Error? WritePackets(PacketBufferList pkts, out long n) => c.WritePackets(pkts, out n);

    public uint MTU() => c.MTU();

    public void SetMTU(uint mtu) => c.SetMTU(mtu);

    public ushort MaxHeaderLength() => c.MaxHeaderLength();

    public LinkAddress LinkAddress() => c.LinkAddress();

    public void SetLinkAddress(LinkAddress addr) => c.SetLinkAddress(addr);

    public LinkEndpointCapabilities Capabilities() => c.Capabilities();

    public void Attach(INetworkDispatcher? dispatcher) => c.Attach(dispatcher);

    public bool IsAttached() => c.IsAttached();

    public void Wait() => c.Wait();

    public ARPHardwareType ARPHardwareType() => c.ARPHardwareType();

    public void AddHeader(PacketBuffer pkt) => c.AddHeader(pkt);

    public bool ParseHeader(PacketBuffer pkt) => c.ParseHeader(pkt);

    public void Close() => c.Close();

    public void SetOnCloseAction(Action? action) => c.SetOnCloseAction(action);
}

/// <summary>The lnkWriter of the oracle: records the packets fifo writes.</summary>
internal sealed class LnkWriter : ILinkWriter
{
    public readonly List<string> Pkts = [];

    public Error? WritePackets(PacketBufferList pkts, out long n)
    {
        lock (Pkts)
        {
            foreach (PacketBuffer p in pkts.AsSlice())
            {
                Pkts.Add($"{p.Hash}:{Hx(p.Data().AsRange().ToSlice())}");
            }
        }
        n = pkts.Len();
        return null;
    }

    public int Count()
    {
        lock (Pkts)
        {
            return Pkts.Count;
        }
    }
}

public class LinkTests
{
    private static readonly Address[] MuxAddrs = [Address.AddrFrom4(10, 0, 0, 1), Address.AddrFrom4(10, 0, 0, 2), Address.AddrFrom4(10, 0, 0, 3)];

    [Fact]
    public void Endpoints()
    {
        var rec = new LnkRec();
        var recB = new LnkRec();
        ChannelEP? c = null;
        ILinkEndpoint? top = null;
        ILinkEndpoint? a = null, b = null;
        ILinkEndpoint? loop = null;
        Gvx.Tcpip.Link.Waitable.Endpoint? wt = null;
        Gvx.Tcpip.Link.Muxed.InjectableEndpoint? mux = null;
        Dictionary<string, ChannelEP> chans = [];
        var muxLog = new List<string>();
        NestedEP? nested = null;
        Gvx.Tcpip.Link.Veth.Endpoint? va = null, vb = null;
        int closed = 0;

        Replay("link", "link.txt", 1000, new()
        {
            ["chan"] = f =>
            {
                rec = new LnkRec();
                c = ChannelLink.New(L(f[1]), (uint)L(f[2]), Lnk.MACs[0]);
                c.LinkEPCapabilities = (LinkEndpointCapabilities)L(f[3]);
                c.SupportedGSOKind = (SupportedGSO)L(f[4]);
                string s = Lnk.Props(c);
                c.Attach(rec);
                return s;
            },
            ["chwrite"] = f => $"{Lnk.Write(c!, Lnk.Pkts(f[1]))} {c!.NumQueued()}",
            ["chread"] = _ => Lnk.ReadAll(c!),
            ["chinject"] = f =>
            {
                PacketBuffer p = Lnk.Inbound(Unhex(f[1]));
                c!.InjectInbound((NetworkProtocolNumber)0x0800, p);
                p.DecRef();
                return rec.Take();
            },
            ["chset"] = f =>
            {
                c!.SetMTU((uint)L(f[1]));
                c.SetLinkAddress(Lnk.LA(f[2]));
                return Lnk.Props(c);
            },
            ["chclosed"] = f =>
            {
                c!.Close();
                return $"{Lnk.Write(c, Lnk.Pkts(f[1]))} {c.NumQueued()}";
            },
            ["eth"] = f =>
            {
                rec = new LnkRec();
                c = ChannelLink.New(8, (uint)L(f[1]), Lnk.LA(f[2]));
                c.LinkEPCapabilities = (LinkEndpointCapabilities)L(f[3]);
                c.SupportedGSOKind = (SupportedGSO)L(f[4]);
                long wrap = L(f[5]);
                ILinkEndpoint lower = wrap == 1 ? PacketSocketLink.New(c) : c;
                ILinkEndpoint e = Bool(f[6]) ? EthernetLink.NewWithNetworkMTU(lower) : EthernetLink.New(lower);
                top = wrap == 2 ? PacketSocketLink.New(e) : e;
                top.Attach(rec);
                return Lnk.Props(top);
            },
            ["ethin"] = f =>
            {
                PacketBuffer p = Lnk.Inbound(Unhex(f[1]));
                c!.InjectInbound(0, p);
                p.DecRef();
                return rec.Take();
            },
            ["ethout"] = f =>
            {
                List<PacketBuffer> pkts = Lnk.Pkts(f[1]);
                foreach (PacketBuffer p in pkts)
                {
                    top!.AddHeader(p);
                }
                string res = Lnk.Write(top!, pkts);
                return $"{res} {Lnk.ReadAll(c!)} {rec.Take()}";
            },
            ["ethparse"] = f =>
            {
                PacketBuffer p = Lnk.Inbound(Unhex(f[1]));
                bool ok = top!.ParseHeader(p);
                string s = $"{B(ok)} {Lnk.Pkt(p)}";
                p.DecRef();
                return s;
            },
            ["ethdetached"] = f =>
            {
                top!.Attach(null);
                PacketBuffer p = Lnk.Inbound(Unhex(f[1]));
                c!.InjectInbound(0, p);
                p.DecRef();
                return $"{B(top.IsAttached())} {B(c.IsAttached())} {rec.Take()}";
            },
            ["pipe"] = f =>
            {
                rec = new LnkRec();
                recB = new LnkRec();
                (a, b) = PipeLink.New(Lnk.MACs[0], Lnk.MACs[1], (uint)L(f[1]));
                if (Bool(f[2]))
                {
                    b.Attach(recB);
                }
                a.Attach(rec);
                return $"{Lnk.Props(a)} / {Lnk.Props(b)}";
            },
            ["pipew"] = f =>
            {
                string res = Lnk.Write(f[1] == "0" ? a! : b!, Lnk.Pkts(f[2]));
                return $"{res} {rec.Take()} {recB.Take()}";
            },
            ["loop"] = f =>
            {
                rec = new LnkRec();
                loop = LoopbackLink.New();
                if (Bool(f[1]))
                {
                    loop.Attach(rec);
                }
                return Lnk.Props(loop);
            },
            ["loopw"] = f => $"{Lnk.Write(loop!, Lnk.Pkts(f[1]))} {rec.Take()}",
            ["loopset"] = f =>
            {
                loop!.SetMTU((uint)L(f[1]));
                loop.SetLinkAddress(Lnk.MACs[1]);
                return Lnk.Props(loop);
            },
            ["wait"] = _ =>
            {
                rec = new LnkRec();
                c = ChannelLink.New(16, 1500, Lnk.MACs[0]);
                wt = WaitableLink.New(c);
                wt.Attach(rec);
                return Lnk.Props(wt);
            },
            ["waitw"] = f => $"{Lnk.Write(wt!, Lnk.Pkts(f[1]))} {Lnk.ReadAll(c!)}",
            ["waitin"] = f =>
            {
                PacketBuffer p = Lnk.Inbound(Unhex(f[1]));
                c!.InjectInbound((NetworkProtocolNumber)0x86dd, p);
                p.DecRef();
                return rec.Take();
            },
            ["waitwrite"] = _ =>
            {
                wt!.WaitWrite();
                return "ok";
            },
            ["waitdispatch"] = _ =>
            {
                wt!.WaitDispatch();
                return "ok";
            },
            ["mux"] = f =>
            {
                rec = new LnkRec();
                muxLog = [];
                chans = [];
                var routes = new Dictionary<Address, IInjectableLinkEndpoint>();
                string[] specs = f[1].Split(',');
                for (int i = 0; i < specs.Length; i++)
                {
                    string[] s = specs[i].Split('.');
                    ChannelEP ch = ChannelLink.New(8, (uint)L(s[0]), Lnk.MACs[i]);
                    ch.LinkEPCapabilities = (LinkEndpointCapabilities)L(s[1]);
                    routes[MuxAddrs[i]] = new LnkInjectable(ch, $"c{i}", muxLog);
                    chans[$"c{i}"] = ch;
                }
                mux = MuxedLink.NewInjectableEndpoint(routes);
                if (Bool(f[2]))
                {
                    mux.Attach(rec);
                }
                return Lnk.Props(mux);
            },
            ["muxw"] = f =>
            {
                var pkts = new List<PacketBuffer>();
                foreach (string s in f[1].Split(','))
                {
                    string[] p = s.Split('.');
                    pkts.Add(Lnk.NewPkt(H.IPv4ProtocolNumber, Unhex(p[1]), default, default, MuxAddrs[L(p[0])]));
                }
                string res = Lnk.Write(mux!, pkts);
                string c1 = chans.TryGetValue("c1", out ChannelEP? ch1) ? Lnk.ReadAll(ch1) : "-";
                return $"{res} {Lnk.ReadAll(chans["c0"])} {c1}";
            },
            ["muxout"] = f =>
            {
                Error? err = mux!.InjectOutbound(MuxAddrs[L(f[1])], View.NewWithData(Unhex(f[2])));
                string s = $"{Lnk.Err(err)} {(muxLog.Count > 0 ? string.Join(",", muxLog) : "-")}";
                muxLog.Clear();
                return s;
            },
            ["muxin"] = f =>
            {
                PacketBuffer p = Lnk.Inbound(Unhex(f[1]));
                mux!.InjectInbound((NetworkProtocolNumber)0x0806, p);
                p.DecRef();
                return rec.Take();
            },
            ["muxset"] = f =>
            {
                mux!.SetMTU((uint)L(f[1]));
                return Lnk.Props(mux);
            },
            ["nested"] = f =>
            {
                rec = new LnkRec();
                c = ChannelLink.New(4, 1400, Lnk.MACs[1]);
                c.SupportedGSOKind = (SupportedGSO)L(f[1]);
                nested = new NestedEP();
                nested.Init(c, rec);
                nested.Attach(rec);
                return $"{Lnk.Props(nested)} {B(ReferenceEquals(nested.Child(), c))}";
            },
            ["nestedw"] = f => $"{Lnk.Write(nested!, Lnk.Pkts(f[1]))} {Lnk.ReadAll(c!)}",
            ["veth"] = f =>
            {
                recB = new LnkRec();
                (va, vb) = VethLink.NewPair((uint)L(f[1]), (uint)L(f[2]));
                vb.Attach(recB);
                closed = 0;
                va.SetOnCloseAction(() => closed++);
                vb.SetOnCloseAction(() => closed += 10);
                LinkAddress la = va.LinkAddress();
                return $"{va.MTU()} {(ulong)va.Capabilities()} {va.GSOMaxSize()} {(int)va.SupportedGSO()} {B(va.IsAttached())} {B(vb.IsAttached())} {B(la.Length == 6 && (la[0] & 3) == 2)}";
            },
            ["vethw"] = f =>
            {
                List<PacketBuffer> pkts = Lnk.Pkts(f[1]);
                int n = pkts.Count;
                string res = Lnk.Write(va!, pkts);
                return $"{res} {recB.Wait(n)}";
            },
            ["vethclosed"] = f =>
            {
                va!.Close();
                vb!.Close();
                string res = Lnk.Write(va, Lnk.Pkts(f[1]));
                return $"{closed} {res}";
            },
            ["circ"] = f =>
            {
                PacketBufferCircularList l = default;
                l.Init(L(f[1]));
                var ops = new List<string>();
                foreach (string step in f[2].Split(','))
                {
                    if (step[0] == 'p')
                    {
                        if (l.HasSpace())
                        {
                            PacketBuffer p = Lnk.Inbound(Unhex(step[1..]));
                            l.PushBack(p);
                            ops.Add("p" + Hx(p.Data().AsRange().ToSlice()));
                        }
                        else
                        {
                            ops.Add("full");
                        }
                    }
                    else
                    {
                        PacketBuffer? front = l.PeekFront();
                        if (front is not null)
                        {
                            ops.Add("f" + Hx(front.Data().AsRange().ToSlice()));
                        }
                        PacketBuffer? p = l.RemoveFront();
                        if (p is null)
                        {
                            ops.Add("nil");
                        }
                        else
                        {
                            ops.Add("r" + Hx(p.Data().AsRange().ToSlice()));
                            p.DecRef();
                        }
                    }
                    ops.Add($"{l.Length()}{B(l.IsEmpty())}{B(l.HasSpace())}");
                }
                l.DecRef();
                return string.Join(" ", ops);
            },
            ["fifo"] = f =>
            {
                var lw = new LnkWriter();
                int nq = (int)L(f[1]);
                IQueueingDiscipline d = FifoLink.New(lw, nq, 64);
                string[] specs = f[2].Split(',');
                foreach (string s in specs)
                {
                    string[] p = s.Split('.');
                    PacketBuffer pkt = Lnk.Inbound(Unhex(p[1]));
                    pkt.Hash = uint.Parse(p[0]);
                    Error? werr = d.WritePacket(pkt);
                    if (werr is not null)
                    {
                        throw new InvalidOperationException(werr.ToString());
                    }
                    pkt.DecRef();
                }
                DateTime deadline = DateTime.UtcNow.AddSeconds(10);
                while (lw.Count() < specs.Length && DateTime.UtcNow < deadline)
                {
                    Thread.Sleep(1);
                }
                d.Close();
                PacketBuffer last = Lnk.Inbound([1]);
                Error? err = d.WritePacket(last);
                last.DecRef();
                var byQueue = new List<string>[nq];
                for (int q = 0; q < nq; q++)
                {
                    byQueue[q] = [];
                }
                foreach (string s in lw.Pkts)
                {
                    byQueue[(int)(uint.Parse(s.Split(':')[0]) % (uint)nq)].Add(s);
                }
                return $"{string.Join("|", byQueue.Select(q => string.Join(",", q)))} {Lnk.Err(err)}";
            },
        });
    }

    [Fact]
    public void Noop()
    {
        Stack s = Stack.New(new Options());
        IEndpoint ep = NoopLink.New(s);
        var lines = new Dictionary<string, string>();
        lines["read"] = Lnk.Err(ep.Read(new SliceWriter(new byte[8]), default, out _));
        Error? werr = ep.Write(new BytesPayloader(ReadOnlyMemory<byte>.Empty), default, out long n);
        lines["write"] = $"{n} {Lnk.Err(werr)}";
        lines["disconnect"] = Lnk.Err(ep.Disconnect());
        lines["connect"] = Lnk.Err(ep.Connect(default));
        lines["shutdown"] = Lnk.Err(ep.Shutdown(ShutdownFlags.ShutdownWrite));
        lines["listen"] = Lnk.Err(ep.Listen(1));
        lines["accept"] = Lnk.Err(ep.Accept(out _, out _, out _));
        lines["bind"] = Lnk.Err(ep.Bind(default));
        lines["local"] = Lnk.Err(ep.GetLocalAddress(out _));
        lines["remote"] = Lnk.Err(ep.GetRemoteAddress(out _));
        lines["readiness"] = ((ulong)ep.Readiness(EventMask.EventIn | EventMask.EventOut)).ToString();
        lines["setsockopt"] = Lnk.Err(ep.SetSockOpt(new SocketDetachFilterOption()));
        lines["setsockoptint"] = Lnk.Err(ep.SetSockOptInt(SockOptInt.ReceiveQueueSizeOption, 1));
        lines["getsockopt"] = Lnk.Err(ep.GetSockOpt(new MulticastInterfaceOption()));
        Error? gierr = ep.GetSockOptInt(SockOptInt.ReceiveQueueSizeOption, out long v);
        lines["getsockoptint"] = $"{v} {Lnk.Err(gierr)}";
        lines["lasterror"] = Lnk.Err(ep.LastError());
        lines["info"] = B(ep.Info() is TransportEndpointInfo info && info.Equals(default(TransportEndpointInfo)));
        lines["state"] = ((Gvx.Tcpip.Transport.Internal.Noop.Endpoint)ep).State().ToString();
        lines["sndbuf"] = ep.SocketOptions().GetSendBufferSize().ToString();
        bool panicked = false;
        try
        {
            ((Gvx.Tcpip.Transport.Internal.Noop.Endpoint)ep).HandlePacket(null!);
        }
        catch (InvalidOperationException)
        {
            panicked = true;
        }
        lines["handlepacket"] = B(panicked);
        ep.Abort();
        ep.ModerateRecvBuf(10);
        ep.SetOwner(null!);
        ep.Close();
        Replay("link", "noop.txt", 20, lines.ToDictionary(kv => kv.Key, kv => (Handler)(_ => kv.Value)));
        s.Close();
    }

    [Fact]
    public void StopFDSignals()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        var fd = Gvx.Tcpip.Link.StopFD.StopFD.New();
        Assert.True(fd.EFD >= 0);
        fd.Stop();
        fd.Stop();
        Span<byte> buf = stackalloc byte[8];
        long r = Gvx.Interop.Posix.Read(fd.EFD, buf);
        Assert.Equal(8, r);
        Assert.Equal(2UL, BinaryPrimitives.ReadUInt64LittleEndian(buf));
        fd.Close();
    }

    [Fact]
    public void FifoQueueFull()
    {
        // A writer that blocks keeps packets in the queue until it fills.
        var gate = new ManualResetEventSlim(false);
        var lw = new BlockingWriter(gate);
        IQueueingDiscipline d = FifoLink.New(lw, 1, 2);
        int full = 0;
        for (int i = 0; i < 10; i++)
        {
            PacketBuffer p = Lnk.Inbound([(byte)i]);
            if (d.WritePacket(p) is ErrNoBufferSpace)
            {
                full++;
            }
            p.DecRef();
        }
        Assert.True(full > 0);
        gate.Set();
        d.Close();
    }

    private sealed class BlockingWriter(ManualResetEventSlim gate) : ILinkWriter
    {
        public Error? WritePackets(PacketBufferList pkts, out long n)
        {
            gate.Wait();
            n = pkts.Len();
            return null;
        }
    }

    [Fact]
    public void ChannelWriteAllocatesNothing()
    {
        ChannelEP c = ChannelLink.New(4, 1500, Lnk.MACs[0]);
        byte[] payload = new byte[64];
        // The list keeps its storage across writes; Reset releases the packet.
        PacketBufferList l = default;
        void Once()
        {
            l.PushBack(Lnk.NewPkt(H.IPv4ProtocolNumber, payload, default, default, default));
            c.WritePackets(l, out _);
            l.Reset();
            c.Read()!.DecRef();
        }
        for (int i = 0; i < 100; i++)
        {
            Once();
        }
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 1000; i++)
        {
            Once();
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.True(allocated == 0, $"allocated {allocated} bytes");
    }
}

/// <summary>Replays sniffer.txt; it swaps the global log target.</summary>
[Collection(CpuidLogCollection.Name)]
public class SnifferTests
{
    private sealed class Capture(int thread) : IEmitter
    {
        public readonly List<string> Msgs = [];

        public void Emit(LogLevel level, DateTimeOffset timestamp, string message, string? file, int line)
        {
            if (Environment.CurrentManagedThreadId == thread)
            {
                Msgs.Add($"{(int)level} {message}");
            }
        }
    }

    [Fact]
    public void Golden()
    {
        var cap = new Capture(Environment.CurrentManagedThreadId);
        IEmitter oldEmitter = Log.Current.Emitter;
        LogLevel oldLevel = Log.Level;
        Log.SetTarget(cap);
        Log.Level = LogLevel.Debug;
        // The pcap header records the local zone offset; the oracle pins
        // time.Local to UTC, and runners differ (windows-11-arm runs in PST).
        SnifferLink.ZoneOverride = TimeZoneInfo.Utc;
        try
        {
            Replay("link", "sniffer.txt", 600, new()
            {
                ["log"] = f =>
                {
                    string[] g = f[3].Split('.');
                    var gso = new GSO
                    {
                        Type = (GSOType)L(g[0]),
                        NeedsCsum = Bool(g[1]),
                        CsumOffset = (ushort)L(g[2]),
                        MSS = (ushort)L(g[3]),
                        L3HdrLen = (ushort)L(g[4]),
                        MaxSize = (uint)L(g[5]),
                    };
                    string quoted = string.Join(" ", f[4..^1]);
                    string prefix = quoted[1..^1];
                    PacketBuffer pkt = Lnk.Inbound(Unhex(f[^1]));
                    pkt.GSOOptions = gso;
                    cap.Msgs.Clear();
                    SnifferLink.LogPacket(prefix, (Direction)L(f[1]), (NetworkProtocolNumber)L(f[2]), pkt);
                    pkt.DecRef();
                    return "[" + string.Join(" ", cap.Msgs.Select(GoText.Quote)) + "]";
                },
                ["pcap"] = f =>
                {
                    using var buf = new MemoryStream();
                    ChannelEP c = ChannelLink.New(8, 1500, default);
                    var s = SnifferLink.NewWithWriter(c, buf, (uint)L(f[1]));
                    uint old = Interlocked.Exchange(ref SnifferLink.LogPackets, 0);
                    try
                    {
                        foreach (string spec in f[2].Split(','))
                        {
                            string[] p = spec.Split('.');
                            byte[] b = Unhex(p[4]);
                            int split = (int)L(p[2]);
                            Gvx.Buffer bb = Gvx.Buffer.MakeWithData(b.AsSpan(0, split));
                            bb.Append(View.NewWithData(b.AsSpan(split)));
                            PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = bb });
                            if (Bool(p[3]))
                            {
                                pkt.NetworkHeader().Consume(20, out _);
                            }
                            DateTimeOffset ts = DateTimeOffset.FromUnixTimeSeconds(L(p[0])).AddTicks(L(p[1]) * 10);
                            s.DumpPacket((Direction)0, H.IPv4ProtocolNumber, pkt, ts);
                            pkt.DecRef();
                        }
                    }
                    finally
                    {
                        Interlocked.Exchange(ref SnifferLink.LogPackets, old);
                    }
                    return Hx(buf.ToArray());
                },
            });
        }
        finally
        {
            SnifferLink.ZoneOverride = null;
            Log.SetTarget(oldEmitter);
            Log.Level = oldLevel;
        }
    }
}

/// <summary>The dg test network protocol of oracle/dgramshadow/emit.go.</summary>
internal sealed class DgProtocol(NetworkProtocolNumber num, List<string> log) : INetworkProtocol
{
    public const int HdrLen = 40;

    public NetworkProtocolNumber Number() => num;

    public (Address Src, Address Dst) ParseAddresses(ReadOnlySpan<byte> b) => (default, default);

    public INetworkEndpoint NewEndpoint(INetworkInterface nic, ITransportDispatcher dispatcher) => new DgEndpoint(nic, num, log);

    public Error? SetOption(ISettableNetworkProtocolOption option) => ErrUnknownProtocolOption.Instance;

    public Error? Option(IGettableNetworkProtocolOption option) => ErrUnknownProtocolOption.Instance;

    public void Close()
    {
    }

    public void Wait()
    {
    }

    public bool Parse(PacketBuffer pkt, out TransportProtocolNumber proto, out bool hasTransportHdr)
    {
        proto = 0;
        hasTransportHdr = false;
        return false;
    }
}

internal sealed class DgEndpoint : INetworkEndpoint, IAddressableEndpoint, IGroupAddressableEndpoint
{
    private readonly AddressableEndpointState _addrs = new();
    private readonly INetworkInterface _nic;
    private readonly NetworkProtocolNumber _num;
    private readonly List<string> _log;
    private readonly Dictionary<Address, int> _groups = [];
    private bool _enabled;

    public DgEndpoint(INetworkInterface nic, NetworkProtocolNumber num, List<string> log)
    {
        _nic = nic;
        _num = num;
        _log = log;
        _addrs.Init(this, default);
    }

    public Error? Enable()
    {
        _enabled = true;
        return null;
    }

    public bool Enabled() => _enabled;

    public void Disable() => _enabled = false;

    public byte DefaultTTL() => _num == H.IPv6ProtocolNumber ? (byte)70 : (byte)64;

    public uint MTU() => _nic.MTU() - DgProtocol.HdrLen;

    public uint EndpointHeaderSize() => DgProtocol.HdrLen;

    public ushort MaxHeaderLength() => DgProtocol.HdrLen;

    public Error? WritePacket(StackRoute r, NetworkHeaderParams parameters, PacketBuffer pkt)
    {
        Span<byte> h = pkt.NetworkHeader().Push(DgProtocol.HdrLen);
        h.Clear();
        r.RemoteAddress().AsSlice().CopyTo(h[0..16]);
        r.LocalAddress().AsSlice().CopyTo(h[16..32]);
        h[32] = (byte)parameters.Protocol;
        h[33] = parameters.TTL;
        h[34] = parameters.TOS;
        h[35] = parameters.DF ? (byte)1 : (byte)0;
        BinaryPrimitives.WriteUInt16BigEndian(h[36..], parameters.ExperimentOptionValue);
        BinaryPrimitives.WriteUInt16BigEndian(h[38..], (ushort)_num);
        pkt.NetworkProtocolNumber = _num;
        if ((r.Loop() & PacketLooping.PacketLoop) != 0)
        {
            _log.Add($"loop{(uint)r.NICID()}:{pkt.Size()}");
        }
        if ((r.Loop() & PacketLooping.PacketOut) == 0)
        {
            return null;
        }
        return _nic.WritePacket(r, pkt);
    }

    public Error? WriteHeaderIncludedPacket(StackRoute r, PacketBuffer pkt) => ErrNotSupported.Instance;

    public void HandlePacket(PacketBuffer pkt)
    {
    }

    public void Close() => _addrs.Cleanup();

    public NetworkProtocolNumber NetworkProtocolNumber() => _num;

    public INetworkEndpointStats Stats() => null!;

    public Error? JoinGroup(Address group)
    {
        _groups[group] = _groups.GetValueOrDefault(group) + 1;
        return null;
    }

    public Error? LeaveGroup(Address group)
    {
        if (!_groups.TryGetValue(group, out int n))
        {
            return ErrBadLocalAddress.Instance;
        }
        if (n == 1)
        {
            _groups.Remove(group);
        }
        else
        {
            _groups[group] = n - 1;
        }
        return null;
    }

    public bool IsInGroup(Address group) => _groups.GetValueOrDefault(group) > 0;

    public Error? AddAndAcquirePermanentAddress(AddressWithPrefix addr, AddressProperties properties, out IAddressEndpoint? ep) =>
        _addrs.AddAndAcquirePermanentAddress(addr, properties, out ep);

    public Error? RemovePermanentAddress(Address addr) => _addrs.RemovePermanentAddress(addr);

    public Error? SetLifetimes(Address addr, AddressLifetimes lifetimes) => _addrs.SetLifetimes(addr, lifetimes);

    public AddressWithPrefix MainAddress() => _addrs.MainAddress();

    public IAddressEndpoint? AcquireAssignedAddress(Address localAddr, bool allowTemp, PrimaryEndpointBehavior tempPEB, bool readOnly) =>
        _addrs.AcquireAssignedAddress(localAddr, allowTemp, tempPEB, readOnly);

    public IAddressEndpoint? AcquireOutgoingPrimaryAddress(Address remoteAddr, Address srcHint, bool allowExpired) =>
        _addrs.AcquireOutgoingPrimaryAddress(remoteAddr, srcHint, allowExpired);

    public List<AddressWithPrefix> PrimaryAddresses() => _addrs.PrimaryAddresses();

    public List<AddressWithPrefix> PermanentAddresses() => _addrs.PermanentAddresses();

    public List<AddressInfo> AddressInfos() => _addrs.AddressInfos();
}

/// <summary>The dgWorld of oracle/dgramshadow/emit.go.</summary>
internal sealed class DgWorld
{
    public readonly Stack S;
    public readonly List<string> Log = [];
    public readonly ChannelEP[] Chs;
    public readonly List<PacketBuffer> Held = [];

    public DgWorld()
    {
        S = Stack.New(new Options
        {
            NetworkProtocols = [_ => new DgProtocol(H.IPv4ProtocolNumber, Log), _ => new DgProtocol(H.IPv6ProtocolNumber, Log)],
        });
        ChannelEP c1 = ChannelLink.New(64, 1500, Lnk.MACs[0]);
        ChannelEP c2 = ChannelLink.New(64, 1280, Lnk.MACs[1]);
        c2.LinkEPCapabilities = LinkEndpointCapabilities.CapabilityTXChecksumOffload;
        Check(S.CreateNICWithOptions((NICID)1, c1, new NICOptions { EnableExperimentIPOption = true }));
        Check(S.CreateNIC((NICID)2, c2));
        Check(S.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = H.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom4(10, 0, 0, 1), 24) }, default));
        Check(S.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = H.IPv6ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(Dg.V6(0xfd00, 1), 64) }, default));
        Check(S.AddProtocolAddress((NICID)2, new ProtocolAddress { Protocol = H.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom4(10, 0, 1, 1), 24) }, default));
        S.SetRouteTable(
        [
            new TcpipRoute { Destination = new AddressWithPrefix(Address.AddrFrom4(10, 0, 0, 0), 24).Subnet(), NIC = (NICID)1 },
            new TcpipRoute { Destination = H.IPv6EmptySubnet, NIC = (NICID)1 },
            new TcpipRoute { Destination = H.IPv4EmptySubnet, Gateway = Address.AddrFrom4(10, 0, 1, 254), NIC = (NICID)2 },
        ]);
        Chs = [c1, c2];
    }

    private static void Check(Error? e)
    {
        if (e is not null)
        {
            throw new InvalidOperationException(e.ToString());
        }
    }

    public string Drain()
    {
        var out_ = new List<string>(Log);
        Log.Clear();
        for (int i = 0; i < Chs.Length; i++)
        {
            for (PacketBuffer? p = Chs[i].Read(); p is not null; p = Chs[i].Read())
            {
                View v = p.ToView();
                out_.Add($"c{i + 1}:{(uint)p.NetworkProtocolNumber}:{p.Mark}:{Hx(v.AsSlice())}");
                v.Release();
                p.DecRef();
            }
        }
        return out_.Count == 0 ? "-" : string.Join(",", out_);
    }

    public void Release()
    {
        foreach (PacketBuffer p in Held)
        {
            p.DecRef();
        }
        Held.Clear();
    }
}

internal static class Dg
{
    public static Address V6(ushort prefix, byte last)
    {
        var b = new byte[16];
        b[0] = (byte)(prefix >> 8);
        b[1] = (byte)prefix;
        b[15] = last;
        return Address.AddrFrom16(b);
    }

    public static string B01(bool b) => b ? "1" : "0";

    public static string Full(FullAddress a) => $"{(uint)a.NIC}/{Hx(a.Addr.AsSlice())}/{a.Port}";

    public static readonly Dictionary<string, SockOptInt> IntOpts = new()
    {
        ["mtud"] = SockOptInt.MTUDiscoverOption,
        ["mttl"] = SockOptInt.MulticastTTLOption,
        ["ttl4"] = SockOptInt.IPv4TTLOption,
        ["hop6"] = SockOptInt.IPv6HopLimitOption,
        ["tos4"] = SockOptInt.IPv4TOSOption,
        ["tc6"] = SockOptInt.IPv6TrafficClassOption,
        ["mif6"] = SockOptInt.IPv6MulticastInterfaceOption,
        ["rqs"] = SockOptInt.ReceiveQueueSizeOption,
    };

    /// <summary>Parses nic/addr.</summary>
    public static (NICID Nic, Address Addr) NicAddr(string s)
    {
        string[] p = s.Split('/');
        return ((NICID)L(p[0]), Addr(p[1]));
    }
}

public class DgramTests
{
    [Fact]
    public void Golden()
    {
        DgWorld? wd = null;
        NetworkEP? e = null;
        SocketOptions? ops = null;
        int notes = 0;

        string State()
        {
            TransportEndpointInfo i = e!.Info();
            bool ok = e.GetRemoteAddress(out FullAddress ra);
            return $"st={(int)e.State()} np={(uint)e.NetProto()} info={(uint)i.NetProto}/{(uint)i.TransProto}/{Hx(i.ID.LocalAddress.AsSlice())}/{i.ID.LocalPort}/{Hx(i.ID.RemoteAddress.AsSlice())}/{i.ID.RemotePort}/{(uint)i.BindNICID}/{Hx(i.BindAddr.AsSlice())}/{(uint)i.RegisterNICID} wb={Dg.B01(e.WasBound())} la={Dg.Full(e.GetLocalAddress())} ra={Dg.Full(ra)}/{Dg.B01(ok)} ss={Dg.B01(e.HasSendSpace())} sb={ops!.GetSendBufferSize()} ev={notes}";
        }

        string With(string res) => $"{res} | {State()}";

        Replay("link", "dgram.txt", 1000, new()
        {
            ["init"] = f =>
            {
                wd = new DgWorld();
                e = new NetworkEP();
                ops = new SocketOptions();
                var wq = new WaiterQueue();
                notes = 0;
                wq.EventRegister(Entry.NewFunctionEntry(EventMask.WritableEvents, _ => notes++));
                ops.InitHandler(new DefaultSocketOptionsHandler(), wd.S, Tcpip.Tcpip.GetStackSendBufferLimits, Tcpip.Tcpip.GetStackReceiveBufferLimits);
                ops.SetSendBufferSize(8192, false);
                e.Init(wd.S, f[1] == "1" ? H.IPv6ProtocolNumber : H.IPv4ProtocolNumber, (TransportProtocolNumber)17, ops, wq);
                return State();
            },
            ["bind"] = f => With(Lnk.Err(e!.Bind(new FullAddress { NIC = (NICID)L(f[1]), Addr = Addr(f[2]), Port = (ushort)L(f[3]) }))),
            ["connect"] = f => With(Lnk.Err(e!.Connect(new FullAddress { NIC = (NICID)L(f[1]), Addr = Addr(f[2]), Port = (ushort)L(f[3]) }))),
            ["disconnect"] = _ =>
            {
                e!.Disconnect();
                return With("nil");
            },
            ["shutdown"] = _ => With(Lnk.Err(e!.Shutdown())),
            ["setint"] = f => With(Lnk.Err(e!.SetSockOptInt(Dg.IntOpts[f[1]], L(f[2])))),
            ["getint"] = f =>
            {
                Error? err = e!.GetSockOptInt(Dg.IntOpts[f[1]], out long v);
                return With($"{v} {Lnk.Err(err)}");
            },
            ["mcastif"] = f =>
            {
                Error? err = e!.SetSockOpt(new MulticastInterfaceOption { NIC = (NICID)L(f[1]), InterfaceAddr = Addr(f[2]) });
                var got = new MulticastInterfaceOption();
                Error? gerr = e.GetSockOpt(got);
                return With($"{Lnk.Err(err)} {(uint)got.NIC}/{Hx(got.InterfaceAddr.AsSlice())} {Lnk.Err(gerr)}");
            },
            ["addmem"] = f => With(Lnk.Err(e!.SetSockOpt(new AddMembershipOption { NIC = (NICID)L(f[1]), InterfaceAddr = Addr(f[2]), MulticastAddr = Addr(f[3]) }))),
            ["rmmem"] = f => With(Lnk.Err(e!.SetSockOpt(new RemoveMembershipOption { NIC = (NICID)L(f[1]), InterfaceAddr = Addr(f[2]), MulticastAddr = Addr(f[3]) }))),
            ["opt"] = f =>
            {
                long v = L(f[2]);
                string res = "nil";
                switch (f[1])
                {
                    case "bcast": ops!.SetBroadcast((v & 1) == 1); break;
                    case "v6only": ops!.SetV6Only((v & 1) == 1); break;
                    case "recverr4": ops!.SetIPv4RecvError((v & 1) == 1); break;
                    case "recverr6": ops!.SetIPv6RecvError((v & 1) == 1); break;
                    case "mloop": ops!.SetMulticastLoop((v & 1) == 1); break;
                    case "mark": ops!.SetMark((uint)(v * 7)); break;
                    case "bindtodev": res = Lnk.Err(ops!.SetBindToDevice((int)v)); break;
                    case "exp": ops!.SetExperimentOptionValue((ushort)(v * 0x101)); break;
                    case "detach": res = Lnk.Err(e!.SetSockOpt(new SocketDetachFilterOption())); break;
                    default: throw new InvalidOperationException(f[1]);
                }
                return With(res);
            },
            ["sendbuf"] = f =>
            {
                ops!.SetSendBufferSize(L(f[1]), true);
                return With("nil");
            },
            ["drop"] = _ =>
            {
                wd!.Release();
                e!.MaybeSignalWritable();
                return With("nil");
            },
            ["close"] = _ =>
            {
                e!.Close();
                return With("nil");
            },
            ["write"] = f =>
            {
                var opts = new WriteOptions();
                if (f[1] != "-")
                {
                    (NICID nic, Address a) = Dg.NicAddr(f[1]);
                    opts.To = new FullAddress { NIC = nic, Addr = a, Port = 9 };
                }
                opts.More = f[2] == "1";
                if (f[3] != "-")
                {
                    opts.ControlMessages.HasTTL = true;
                    opts.ControlMessages.TTL = (byte)L(f[3]);
                }
                if (f[4] != "-")
                {
                    opts.ControlMessages.HasHopLimit = true;
                    opts.ControlMessages.HopLimit = (byte)L(f[4]);
                }
                if (f[5] != "-")
                {
                    (NICID nic, Address a) = Dg.NicAddr(f[5]);
                    opts.ControlMessages.HasIPv6PacketInfo = true;
                    opts.ControlMessages.IPv6PacketInfo = new IPv6PacketInfo { NIC = nic, Addr = a };
                }
                bool keep = f[6] == "1";
                byte[] payload = Unhex(f[7]);
                Error? err = e!.AcquireContextForWrite(opts, out WriteContext ctx);
                if (err is not null)
                {
                    return With(Lnk.Err(err));
                }
                WritePacketInfo info = ctx.PacketInfo();
                string res = $"pi={(uint)info.NetProto}/{Hx(info.LocalAddress.AsSlice())}/{Hx(info.RemoteAddress.AsSlice())}/{info.MaxHeaderLength}/{Dg.B01(info.RequiresTXTransportChecksum)} mtu={ctx.MTU()}";
                PacketBuffer? pkt = ctx.TryNewPacketBuffer(info.MaxHeaderLength, Gvx.Buffer.MakeWithData(payload));
                if (pkt is null)
                {
                    ctx.Release();
                    return With(res + " nobuf");
                }
                Error? werr = ctx.WritePacket(pkt, false);
                ctx.Release();
                if (keep)
                {
                    wd!.Held.Add(pkt);
                }
                else
                {
                    pkt.DecRef();
                }
                return With($"{res} w={Lnk.Err(werr)} out={wd!.Drain()}");
            },
            ["end"] = _ =>
            {
                e!.Close();
                wd!.Release();
                wd.S.Close();
                wd.S.Wait();
                return With(wd.Drain());
            },
        });
    }
}
