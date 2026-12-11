// Differential tests for the private NAT relay and its packet meter
// (pkg/tcpip/stack/nat_bandwidth_xplat.go and the metered paths of the IP
// layers, fragmentation, and the UDP and TCP forwarders). They replay
// tests/golden/natrelay/natrelay.txt from oracle/golden_natrelay.go on a C#
// stack built like the oracle's and compare every packet each link writes
// with its owner, every meter call, and every datagram the endpoints read.

using System.Globalization;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Network.Ipv6;
using Gvx.Tcpip.Stack;
using Gvx.Tcpip.Transport.Tcp;
using Gvx.Tcpip.Transport.Udp;
using Gvx.Time;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using StackT = Gvx.Tcpip.Stack.Stack;
using TcpForwarder = Gvx.Tcpip.Transport.Tcp.Forwarder;
using TcpForwarderRequest = Gvx.Tcpip.Transport.Tcp.ForwarderRequest;
using TcpipRoute = Gvx.Tcpip.Route;
using UdpForwarder = Gvx.Tcpip.Transport.Udp.Forwarder;
using Xsum = Gvx.Tcpip.Checksum;

namespace Gvx.Tests;

public class NatRelayTests
{
    private static readonly Address[][] Ips =
    [
        [Address.AddrFrom4(10, 0, 0, 1), Address.AddrFrom4(10, 0, 0, 2), Address.AddrFrom4(8, 8, 8, 8), Address.AddrFrom4(224, 0, 0, 251), Address.AddrFrom4(192, 168, 1, 1), Address.AddrFrom4(10, 0, 0, 255)],
        [BridgeTests.V6(0xfd00, 1), BridgeTests.V6(0xfd00, 2), BridgeTests.V6(0x2001, 8), Address.AddrFrom16([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb]), BridgeTests.V6(0xfd01, 1)],
    ];

    private static NetworkProtocolNumber Proto(int v6) => BridgeTests.Proto(v6);

    private static string Bool(bool b) => b ? "true" : "false";

    /// <summary>Records what the stack writes, with each packet's owner (nrlLink).</summary>
    private sealed class Link(World w, string name) : ILinkEndpoint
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

        public LinkEndpointCapabilities Capabilities() => 0;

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
                Gvx.View v = p.ToView();
                byte[] b = v.AsSlice().ToArray();
                v.Release();
                w.Add($" out {name} {w.OwnerName(p.Owner)} {Convert.ToHexStringLower(b)}");
                if (name == "pipe")
                {
                    w.NotePipe(b);
                }
            }
            n = pkts.Len();
            return null;
        }
    }

    private sealed record Pending(PacketBuffer Pkt, Action<PacketBuffer> Deliver, Action? Release);

    /// <summary>A scripted packet meter (nrlMeter).</summary>
    private sealed class Meter(World w) : INATPacketMeter
    {
        public bool IsEnabled = true;
        public bool Allow = true;
        public readonly List<Pending> Queue = [];

        public bool Enabled() => IsEnabled;

        public void Enqueue(PacketBuffer pkt, long bytes, Action<PacketBuffer> deliver, Action? release)
        {
            pkt.IncRef();
            Queue.Add(new Pending(pkt, deliver, release));
            w.Add($" enq {Queue.Count} {bytes} {Bool(release is not null)}");
        }

        public bool Allows(PacketBuffer pkt)
        {
            w.Add($" allows {Bool(Allow)}");
            return Allow;
        }

        public bool Run(Action deliver)
        {
            w.Add(" run");
            deliver();
            return true;
        }
    }

    /// <summary>A CreateNATRelayEndpoint call in progress (nrlCreate).</summary>
    private sealed class Create
    {
        public int Slot;
        public TcpForwarderRequest Req = null!;
        public Queue Wq = null!;
        public readonly ManualResetEventSlim Done = new();
        public CancellationTokenSource Cts = null!;
        public IEndpoint? Ep;
        public Error? Err;
        public bool Notified;
    }

    private sealed class World
    {
        public StackT S = null!;
        public TcpTestClock Clock = null!;
        public readonly Link[] Links = new Link[2];
        public Meter M = null!;
        public readonly NATRelayOwner Relay = new();
        public NATPacketInput Input = null!;
        public int Epochs;
        public readonly Lock LogMu = new();
        public readonly List<string> Log = [];
        public readonly List<IEndpoint> Udps = [];
        public readonly List<string> UdpNames = [];
        public TcpForwarder Fwd = null!;
        public readonly System.Collections.Concurrent.BlockingCollection<TcpForwarderRequest> FwdCh = new(1);
        public readonly List<TcpForwarderRequest> FwdPending = [];
        public readonly List<Create> Creates = [];
        public readonly List<IEndpoint> Tcps = [];
        public IEndpoint Listener = null!;
        public readonly Dictionary<ushort, uint> SynAck = [];

        public void Add(string s)
        {
            lock (LogMu)
            {
                Log.Add(s);
            }
        }

        public string OwnerName(IPacketOwner? o) => o switch
        {
            null => "nil",
            NATRelayOwner r => r == Relay ? "relay" : "otherrelay",
            NATPacketInput => "input",
            _ => "other",
        };

        public void NotePipe(byte[] b)
        {
            TransportProtocolNumber proto;
            int ihl;
            if (b[0] >> 4 == 6)
            {
                proto = new IPv6(b).TransportProtocol();
                ihl = H.IPv6MinimumSize;
            }
            else
            {
                var ip = new IPv4(b);
                proto = ip.TransportProtocol();
                ihl = ip.HeaderLength();
            }
            if (proto != H.TCPProtocolNumber || b.Length - ihl < H.TCPMinimumSize)
            {
                return;
            }
            var h = new TCP(b.AsSpan(ihl));
            if (h.Flags().Value == (H.TCPFlagSyn.Value | H.TCPFlagAck.Value))
            {
                lock (LogMu)
                {
                    SynAck[h.DestinationPort()] = h.SequenceNumber();
                }
            }
        }

        public void Settle() => TcpProtocol.FromStack(S).Dispatcher.Quiesce();

        public void Barrier()
        {
            Settle();
            Clock.Advance(0, Settle);
        }
    }

    private static void Check(Error? e) => Assert.Null(e);

    private static World NewWorld(ulong seed)
    {
        var w = new World { Clock = new TcpTestClock((long)seed * Duration.Second.Nanoseconds()) };
        w.M = new Meter(w);
        w.Input = NATPacketInput.NewNATPacketInput(w.M, w.Relay);
        w.S = StackT.New(new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols = [Ipv4.NewProtocol, Ipv6.NewProtocol],
            TransportProtocols = [Udp.NewProtocol, Tcp.NewProtocolWithProcessors("reno", null, 1)],
            Clock = w.Clock,
            RandSource = new SplitMixSource(seed),
            SecureRNG = new IpTestReader(seed + 1000),
        });
        string[] names = ["pipe", "uplink"];
        for (int i = 0; i < 2; i++)
        {
            w.Links[i] = new Link(w, names[i]);
            Check(w.S.CreateNICWithOptions((NICID)(i + 1), w.Links[i], new NICOptions { Name = names[i] }));
        }
        for (int v6 = 0; v6 < 2; v6++)
        {
            int pl = v6 == 1 ? 64 : 24;
            foreach ((int nic, Address addr) in new[] { (1, Ips[v6][0]), (2, Ips[v6][4]) })
            {
                Check(w.S.AddProtocolAddress((NICID)nic, new ProtocolAddress { Protocol = Proto(v6), AddressWithPrefix = new AddressWithPrefix(addr, pl) }, default));
            }
            Check(w.S.SetForwardingDefaultAndAllNICs(Proto(v6), true));
        }
        w.S.SetRouteTable(
        [
            new TcpipRoute { Destination = new AddressWithPrefix(Ips[0][0], 24).Subnet(), NIC = (NICID)1 },
            new TcpipRoute { Destination = new AddressWithPrefix(Ips[1][0], 64).Subnet(), NIC = (NICID)1 },
            new TcpipRoute { Destination = new AddressWithPrefix(H.IPv4Any, 0).Subnet(), NIC = (NICID)2 },
            new TcpipRoute { Destination = new AddressWithPrefix(H.IPv6Any, 0).Subnet(), NIC = (NICID)2 },
        ]);
        for (int v6 = 0; v6 < 2; v6++)
        {
            NewUdp(w, $"L{v6}", v6, Ips[v6][0], 53, null);
            IPacketOwner?[] owners = [null, w.Relay];
            for (int k = 0; k < 2; k++)
            {
                IEndpoint ep = NewUdp(w, $"M{v6}{k}", v6, default, 5353, owners[k]);
                Check(ep.SetSockOpt(new AddMembershipOption { NIC = (NICID)1, MulticastAddr = Ips[v6][3] }));
            }
        }
        Check(w.S.NewEndpoint(Tcp.ProtocolNumber, H.IPv4ProtocolNumber, new Queue(), out IEndpoint? l));
        Check(l!.Bind(new FullAddress { Addr = Ips[0][0], Port = 22 }));
        Check(l.Listen(4));
        w.Listener = l;

        UdpForwarder ufwd = UdpForwarder.NewForwarder(w.S, r =>
        {
            TransportEndpointID id = r.ID();
            if (id.LocalPort == 9)
            {
                w.Add($" udpdecline {id.RemotePort}");
                return false;
            }
            Error? err = r.CreateEndpoint(new Queue(), out IEndpoint? ep);
            w.Add($" udpfwd {id.RemotePort}>{id.LocalPort} {TcpTests.ErrName(err)}");
            if (err is null)
            {
                w.Udps.Add(ep!);
                w.UdpNames.Add($"F{w.Udps.Count}");
            }
            return true;
        });
        w.Fwd = TcpForwarder.NewForwarder(w.S, 0, 2, r => w.FwdCh.Add(r));
        w.S.SetNATRelayTransportHandler(Udp.ProtocolNumber, ufwd.HandlePacket);
        w.S.SetNATRelayTransportHandler(Tcp.ProtocolNumber, (id, pkt) => FwdHandle(w, id, pkt));
        return w;
    }

    private static IEndpoint NewUdp(World w, string name, int v6, Address addr, ushort port, IPacketOwner? owner)
    {
        Check(w.S.NewEndpoint(Udp.ProtocolNumber, Proto(v6), new Queue(), out IEndpoint? ep));
        if (v6 == 1)
        {
            ep!.SocketOptions().SetV6Only(true);
        }
        ep!.SocketOptions().SetReusePort(true);
        if (owner is not null)
        {
            ep.SetOwner(owner);
        }
        Check(ep.Bind(new FullAddress { Addr = addr, Port = port }));
        w.Udps.Add(ep);
        w.UdpNames.Add(name);
        return ep;
    }

    /// <summary>Wraps the TCP forwarder and waits for the handler it starts (fwdHandle).</summary>
    private static bool FwdHandle(World w, TransportEndpointID id, PacketBuffer pkt)
    {
        TCPFlags f = new TCP(pkt.TransportHeader().Slice()).Flags();
        bool inFlight = w.Fwd.InFlight(id, out int count);
        bool spawn = f.Contains(H.TCPFlagSyn) && !f.Contains(H.TCPFlagAck) && !inFlight && count < 2;
        bool ok = w.Fwd.HandlePacket(id, pkt);
        if (spawn)
        {
            TcpForwarderRequest req = w.FwdCh.Take();
            w.FwdPending.Add(req);
            w.Add($" tcpreq {req.ID().RemotePort}>{req.ID().LocalPort}");
        }
        return ok;
    }

    /// <summary>Collects relay handshakes whose queue was notified (finishCreates).</summary>
    private static void FinishCreates(World w, bool all)
    {
        var kept = new List<Create>();
        foreach (Create c in w.Creates)
        {
            bool n;
            lock (w.LogMu)
            {
                n = c.Notified;
            }
            if (!n && !all)
            {
                kept.Add(c);
                continue;
            }
            c.Done.Wait();
            w.Add($" tcpep {c.Slot} {TcpTests.ErrName(c.Err)}");
            if (c.Err is null)
            {
                w.Tcps.Add(c.Ep!);
                if (c.Ep is INATRelayEndpoint relay)
                {
                    w.Add($" tcpowner {Bool(relay.NATRelayOwner() == w.Relay)}");
                }
            }
            c.Req.Complete(false);
        }
        w.Creates.Clear();
        w.Creates.AddRange(kept);
    }

    private static byte[] Wrap(int v6, TransportProtocolNumber proto, Address src, Address dst, byte[] l4)
    {
        if (v6 == 1)
        {
            var b6 = new byte[H.IPv6MinimumSize + l4.Length];
            new IPv6(b6).Encode(new IPv6Fields { PayloadLength = (ushort)l4.Length, TransportProtocol = proto, HopLimit = 64, SrcAddr = src, DstAddr = dst });
            l4.CopyTo(b6.AsSpan(H.IPv6MinimumSize));
            return b6;
        }
        var b = new byte[H.IPv4MinimumSize + l4.Length];
        var ip = new IPv4(b);
        ip.Encode(new IPv4Fields { TotalLength = (ushort)b.Length, Protocol = (byte)proto, TTL = 64, SrcAddr = src, DstAddr = dst });
        ip.SetChecksum((ushort)~ip.CalculateChecksum());
        l4.CopyTo(b.AsSpan(H.IPv4MinimumSize));
        return b;
    }

    private static byte[] TcpSegment(int v6, Address src, Address dst, ushort sport, ushort dport, uint seq, uint ack, byte flags, byte[] payload)
    {
        bool syn = (flags & H.TCPFlagSyn.Value) != 0;
        int thl = H.TCPMinimumSize + (syn ? 4 : 0);
        var l4 = new byte[thl + payload.Length];
        var h = new TCP(l4);
        h.Encode(new TCPFields { SrcPort = sport, DstPort = dport, SeqNum = seq, AckNum = ack, DataOffset = (byte)thl, Flags = (TCPFlags)flags, WindowSize = 30000 });
        if (syn)
        {
            H.EncodeMSSOption(1400, l4.AsSpan(H.TCPMinimumSize));
        }
        payload.CopyTo(l4.AsSpan(thl));
        ushort xsum = H.PseudoHeaderChecksum(H.TCPProtocolNumber, src, dst, (ushort)l4.Length);
        h.SetChecksum((ushort)~Xsum.Calculate(l4, xsum));
        return Wrap(v6, H.TCPProtocolNumber, src, dst, l4);
    }

    private static byte[] Fragment(int v6, Address src, Address dst, ushort dport, int n, int k, uint id)
    {
        byte[] full = BridgeTests.IPPacket(v6, "udp", src, dst, 40000, dport, BridgeTests.Payload(n), false);
        byte[] l4 = full[(v6 == 1 ? H.IPv6MinimumSize : H.IPv4MinimumSize)..];
        byte[] piece = k == 1 ? l4[16..] : l4[..16];
        int off = k == 1 ? 16 : 0;
        bool more = k == 0;
        if (v6 == 1)
        {
            var b6 = new byte[H.IPv6MinimumSize + H.IPv6FragmentHeaderSize + piece.Length];
            new IPv6(b6).Encode(new IPv6Fields
            {
                PayloadLength = (ushort)(H.IPv6FragmentHeaderSize + piece.Length),
                TransportProtocol = H.UDPProtocolNumber,
                HopLimit = 64,
                SrcAddr = src,
                DstAddr = dst,
                ExtensionHeaders = new IPv6SerializableExtHdr[] { new IPv6SerializableFragmentExtHdr { FragmentOffset = (ushort)(off / 8), M = more, Identification = id } },
            });
            piece.CopyTo(b6.AsSpan(H.IPv6MinimumSize + H.IPv6FragmentHeaderSize));
            return b6;
        }
        var b = new byte[H.IPv4MinimumSize + piece.Length];
        var ip = new IPv4(b);
        ip.Encode(new IPv4Fields
        {
            TotalLength = (ushort)b.Length,
            ID = (ushort)id,
            Flags = (byte)(more ? H.IPv4FlagMoreFragments : 0),
            FragmentOffset = (ushort)off,
            Protocol = (byte)H.UDPProtocolNumber,
            TTL = 64,
            SrcAddr = src,
            DstAddr = dst,
        });
        ip.SetChecksum((ushort)~ip.CalculateChecksum());
        piece.CopyTo(b.AsSpan(H.IPv4MinimumSize));
        return b;
    }

    private static void Inject(World w, int v6, bool nat, byte[] b)
    {
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(b) });
        if (nat)
        {
            pkt.Owner = w.Input;
        }
        w.Links[0].Disp!.DeliverNetworkPacket(Proto(v6), pkt);
        pkt.DecRef();
    }

    private static string Exec(World w, string[] f)
    {
        int A(int i) => int.Parse(f[i], CultureInfo.InvariantCulture);
        long L(int i) => long.Parse(f[i], CultureInfo.InvariantCulture);
        switch (f[0])
        {
            case "udp":
            case "icmp":
            case "proto":
            {
                int v6 = A(1);
                bool nat = f[2] == "1";
                Address src = Ips[v6][A(3)], dst = Ips[v6][A(4)];
                byte[] b = f[0] == "proto"
                    ? Wrap(v6, (TransportProtocolNumber)99, src, dst, BridgeTests.Payload(A(6)))
                    : BridgeTests.IPPacket(v6, f[0], src, dst, 40000, (ushort)A(5), BridgeTests.Payload(A(6)), false);
                Inject(w, v6, nat, b);
                return "ok";
            }
            case "frag":
            {
                int v6 = A(1);
                Inject(w, v6, f[2] == "1", Fragment(v6, Ips[v6][1], Ips[v6][A(3)], (ushort)A(4), A(5), A(6), (uint)L(7)));
                return "ok";
            }
            case "tcp":
            {
                int v6 = A(1);
                byte[] b = TcpSegment(v6, Ips[v6][1], Ips[v6][A(3)], (ushort)A(4), (ushort)A(5), (uint)L(6), (uint)L(7), (byte)A(8), BridgeTests.Payload(A(9)));
                Inject(w, v6, f[2] == "1", b);
                return "ok";
            }
            case "drain":
            {
                if (w.M.Queue.Count == 0)
                {
                    return "empty";
                }
                Pending p = w.M.Queue[0];
                w.M.Queue.RemoveAt(0);
                if (f[1] == "1")
                {
                    p.Deliver(p.Pkt);
                }
                p.Release?.Invoke();
                p.Pkt.DecRef();
                return w.M.Queue.Count.ToString(CultureInfo.InvariantCulture);
            }
            case "epoch":
                w.Input.RetireReassembly();
                w.Epochs++;
                w.Input = NATPacketInput.NewNATPacketInput(w.M, w.Relay);
                return w.Epochs.ToString(CultureInfo.InvariantCulture);
            case "meter":
                w.M.IsEnabled = f[1] == "1";
                w.M.Allow = f[2] == "1";
                return "ok";
            case "adv":
                w.Clock.Advance(L(1), w.Settle);
                return "ok";
            case "accept":
            case "cancel":
                return StartCreate(w, f[0] == "cancel");
            case "reject":
            {
                if (w.FwdPending.Count == 0)
                {
                    return "none";
                }
                TcpForwarderRequest req = w.FwdPending[0];
                w.FwdPending.RemoveAt(0);
                Action<TransportEndpointID>? reply = null;
                if (f[1] == "1")
                {
                    reply = id => w.Add($" reply {id.RemotePort}>{id.LocalPort}");
                }
                req.CompleteNATRejection(reply);
                return "ok";
            }
            case "cancelall":
            {
                int n = 0;
                foreach (Create c in w.Creates)
                {
                    if (c.Done.IsSet)
                    {
                        continue;
                    }
                    c.Cts.Cancel();
                    c.Done.Wait();
                    lock (w.LogMu)
                    {
                        c.Notified = true;
                    }
                    n++;
                }
                return n.ToString(CultureInfo.InvariantCulture);
            }
            case "tread":
            {
                int i = A(1);
                if (i >= w.Tcps.Count)
                {
                    return "none";
                }
                var sink = new TcpTestSink();
                Error? err = w.Tcps[i].Read(sink, default, out ReadResult res);
                return $"{res.Count} {Convert.ToHexStringLower(sink.Bytes.ToArray())} {TcpTests.ErrName(err)}";
            }
            default:
                throw new InvalidOperationException("unknown op " + f[0]);
        }
    }

    private static string StartCreate(World w, bool cancel)
    {
        if (w.FwdPending.Count == 0)
        {
            return "none";
        }
        TcpForwarderRequest req = w.FwdPending[0];
        w.FwdPending.RemoveAt(0);
        var c = new Create { Slot = w.Creates.Count + w.Tcps.Count, Req = req, Wq = new Queue(), Cts = new CancellationTokenSource() };
        if (cancel)
        {
            c.Cts.Cancel();
        }
        c.Wq.EventRegister(Entry.NewFunctionEntry((EventMask)0xffff, _ =>
        {
            lock (w.LogMu)
            {
                c.Notified = true;
            }
        }));
        int before;
        lock (w.LogMu)
        {
            before = w.Log.Count;
        }
        var th = new Thread(() =>
        {
            c.Err = req.CreateNATRelayEndpoint(c.Cts.Token, c.Wq, out c.Ep);
            c.Done.Set();
        })
        {
            IsBackground = true,
        };
        th.Start();
        while (true)
        {
            if (c.Done.IsSet)
            {
                w.Creates.Add(c);
                lock (w.LogMu)
                {
                    c.Notified = true;
                }
                return "started";
            }
            int n;
            lock (w.LogMu)
            {
                n = w.Log.Count;
            }
            if (n > before)
            {
                w.Creates.Add(c);
                return "started";
            }
            Thread.Sleep(1);
        }
    }

    private static List<string> Run(World w, string op)
    {
        lock (w.LogMu)
        {
            w.Log.Clear();
        }
        string res = Exec(w, op.Split(' '));
        w.Barrier();
        FinishCreates(w, false);
        for (int i = 0; i < w.Udps.Count; i++)
        {
            while (true)
            {
                var sink = new TcpTestSink();
                if (w.Udps[i].Read(sink, new ReadOptions { NeedRemoteAddr = true }, out ReadResult rr) is not null)
                {
                    break;
                }
                w.Add($" rx {w.UdpNames[i]} {Convert.ToHexStringLower(sink.Bytes.ToArray())} {rr.RemoteAddr.Addr}:{rr.RemoteAddr.Port}");
            }
        }
        var lines = new List<string> { " = " + res };
        lock (w.LogMu)
        {
            lines.AddRange(w.Log);
        }
        return lines;
    }

    private sealed class NowMeter : INATPacketMeter
    {
        public bool Enabled() => true;

        public void Enqueue(PacketBuffer pkt, long bytes, Action<PacketBuffer> deliver, Action? release)
        {
            deliver(pkt);
            release?.Invoke();
        }

        public bool Allows(PacketBuffer pkt) => true;

        public bool Run(Action deliver)
        {
            deliver();
            return true;
        }
    }

    private sealed class DiscardWriter : Gvx.Io.IWriter
    {
        public Gvx.Errors.Errno Write(ReadOnlySpan<byte> p, out int n)
        {
            n = p.Length;
            return Gvx.Errors.Errno.NOERRNO;
        }
    }

    /// <summary>
    /// A relayed datagram, metered at the IP layer but not admitted, reaches
    /// its endpoint without allocating more than an ordinary datagram does
    /// (BenchmarkNATRelayUDPDeliver). UDP receive itself allocates, as in Go
    /// (UdpAllocationTests).
    /// </summary>
    [Fact]
    public void RelayDeliverAddsNoAllocation()
    {
        var w = new World { Clock = new TcpTestClock(0) };
        w.S = StackT.New(new Gvx.Tcpip.Stack.Options { NetworkProtocols = [Ipv4.NewProtocol, Ipv6.NewProtocol], TransportProtocols = [Udp.NewProtocol] });
        var link = new Link(w, "pipe");
        Check(w.S.CreateNIC((NICID)1, link));
        var relay = new NATRelayOwner();
        NATPacketInput input = NATPacketInput.NewNATPacketInput(new NowMeter(), relay);
        var eps = new IEndpoint[2];
        var pkts = new byte[2][];
        for (int v6 = 0; v6 < 2; v6++)
        {
            Check(w.S.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = Proto(v6), AddressWithPrefix = new AddressWithPrefix(Ips[v6][0], v6 == 1 ? 64 : 24) }, default));
            Check(w.S.NewEndpoint(Udp.ProtocolNumber, Proto(v6), new Queue(), out IEndpoint? ep));
            ep!.SetOwner(relay);
            Check(ep.Bind(new FullAddress { Addr = Ips[v6][0], Port = 7000 }));
            eps[v6] = ep;
            pkts[v6] = BridgeTests.IPPacket(v6, "udp", Ips[v6][1], Ips[v6][0], 40000, 7000, new byte[64], false);
        }
        w.S.SetRouteTable(
        [
            new TcpipRoute { Destination = new AddressWithPrefix(Ips[0][0], 24).Subnet(), NIC = (NICID)1 },
            new TcpipRoute { Destination = new AddressWithPrefix(Ips[1][0], 64).Subnet(), NIC = (NICID)1 },
        ]);
        var sink = new DiscardWriter();
        long[] relayed = new long[2];
        long[] plain = new long[2];
        for (int v6 = 0; v6 < 2; v6++)
        {
            relayed[v6] = Alloc.Min(() => DeliverRead(v6, input));
            plain[v6] = Alloc.Min(() => DeliverRead(v6, null));
        }
        foreach (IEndpoint ep in eps)
        {
            ep.Close();
        }
        w.S.Close();
        w.S.Wait();
        for (int v6 = 0; v6 < 2; v6++)
        {
            Assert.True(relayed[v6] <= plain[v6], $"v6={v6}: relayed {relayed[v6]} bytes, plain {plain[v6]} bytes");
        }

        void DeliverRead(int f, NATPacketInput? owner)
        {
            for (int i = 0; i < 100; i++)
            {
                PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(pkts[f]) });
                pkt.Owner = owner;
                link.Disp!.DeliverNetworkPacket(Proto(f), pkt);
                pkt.DecRef();
                if (eps[f].Read(sink, default, out _) is not null)
                {
                    throw new InvalidOperationException("no datagram");
                }
            }
        }
    }

    [Fact]
    public void Golden()
    {
        using var reader = new StreamReader(Gvx.Tests.Golden.PathOf("natrelay", "natrelay.txt"));
        string? line = reader.ReadLine();
        int scenarios = 0;
        while (line is not null)
        {
            Assert.StartsWith("scenario ", line);
            ulong seed = ulong.Parse(line["scenario ".Length..], CultureInfo.InvariantCulture);
            World w = NewWorld(seed);
            line = reader.ReadLine();
            try
            {
                while (line is not null && line.StartsWith("op ", StringComparison.Ordinal))
                {
                    string op = line[3..];
                    var expected = new List<string>();
                    line = reader.ReadLine();
                    while (line is not null && line.StartsWith(' '))
                    {
                        expected.Add(line);
                        line = reader.ReadLine();
                    }
                    List<string> actual = Run(w, op);
                    Assert.True(expected.SequenceEqual(actual), $"scenario {seed} op {op}\nexpected:\n{string.Join("\n", expected)}\nactual:\n{string.Join("\n", actual)}");
                }
                Assert.Equal("end", line);
                line = reader.ReadLine();
            }
            finally
            {
                FinishCreates(w, true);
                foreach (IEndpoint ep in w.Tcps)
                {
                    ep.Abort();
                }
                foreach (IEndpoint ep in w.Udps)
                {
                    ep.Close();
                }
                w.Listener.Close();
                w.Barrier();
                w.S.Close();
                w.S.Wait();
            }
            scenarios++;
        }
        Assert.Equal(12, scenarios);
    }
}
