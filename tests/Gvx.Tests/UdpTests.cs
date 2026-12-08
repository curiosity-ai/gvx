// Differential tests for pkg/tcpip/transport/{udp,icmp,raw}, replaying
// tests/golden/udp/udp.txt from oracle/golden_udp.go.

using System.Globalization;
using System.Reflection;
using System.Text;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Stack;
using Gvx.Tcpip.Transport.Icmp;
using Gvx.Tcpip.Transport.Raw;
using Gvx.Tcpip.Transport.Udp;
using Gvx.Time;
using Gvx.Waiter;
using static Gvx.Tests.TcpipGolden;
using H = Gvx.Tcpip.Header.Header;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Tests;

public class UdpTests
{
    private static readonly Address[] UdpAddrs =
    [
        Address.AddrFrom4(10, 0, 0, 1), Address.AddrFrom4(10, 0, 0, 2), Address.AddrFrom4(192, 168, 1, 1),
        Address.AddrFrom4(192, 168, 1, 7), Address.AddrFrom4(10, 0, 0, 255), Address.AddrFrom4(255, 255, 255, 255),
        Address.AddrFrom4(224, 0, 0, 1), Address.AddrFrom4(224, 0, 1, 5), Address.AddrFrom4(8, 8, 8, 8),
        default, Address.AddrFrom4(0, 0, 0, 0), Address.AddrFrom4(1, 2, 3, 4),
        Address.AddrFrom16([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 2]),
        Address.AddrFrom16([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 1]),
        Address.AddrFrom16([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
    ];

    private const int KindUDP4 = 0;
    private const int KindUDP6 = 1;
    private const int KindICMP4 = 2;
    private const int KindICMP6 = 3;
    private const int KindRawUDP = 4;
    private const int KindRawICMP = 5;
    private const int KindRawUnassoc = 6;

    private static string ErrName(Error? e) => e is null ? "nil" : e.GetType().Name;

    private static string Full(FullAddress a) => $"{(int)a.NIC}/{a.Addr}/{a.Port}";

    private static string Info(IEndpoint ep)
    {
        var i = (TransportEndpointInfo)ep.Info();
        return $"{(ulong)i.NetProto}/{(ulong)i.TransProto}/{i.ID.LocalPort}/{i.ID.LocalAddress}/{i.ID.RemotePort}/{i.ID.RemoteAddress}/{(int)i.BindNICID}/{i.BindAddr}/{(int)i.RegisterNICID}/{ep.State()}";
    }

    private static string CM(in ReceivableControlMessages cm)
    {
        var b = new StringBuilder();
        if (cm.HasTimestamp)
        {
            b.Append(CultureInfo.InvariantCulture, $"ts{(cm.Timestamp - DateTime.UnixEpoch).Ticks * 100}");
        }
        if (cm.HasTOS)
        {
            b.Append(CultureInfo.InvariantCulture, $",tos{cm.TOS}");
        }
        if (cm.HasTTL)
        {
            b.Append(CultureInfo.InvariantCulture, $",ttl{cm.TTL}");
        }
        if (cm.HasTClass)
        {
            b.Append(CultureInfo.InvariantCulture, $",tc{cm.TClass}");
        }
        if (cm.HasHopLimit)
        {
            b.Append(CultureInfo.InvariantCulture, $",hl{cm.HopLimit}");
        }
        if (cm.HasIPPacketInfo)
        {
            b.Append(CultureInfo.InvariantCulture, $",pi{(int)cm.PacketInfo.NIC}/{cm.PacketInfo.LocalAddr}/{cm.PacketInfo.DestinationAddr}");
        }
        if (cm.HasIPv6PacketInfo)
        {
            b.Append(CultureInfo.InvariantCulture, $",pi6{(int)cm.IPv6PacketInfo.NIC}/{cm.IPv6PacketInfo.Addr}");
        }
        if (cm.HasOriginalDstAddress)
        {
            b.Append(CultureInfo.InvariantCulture, $",od{Full(cm.OriginalDstAddress)}");
        }
        return b.ToString();
    }

    private static string SockErr(SockError? e)
    {
        if (e is null)
        {
            return "none";
        }
        ReadOnlySpan<byte> payload = e.Payload is null ? default : e.Payload.AsSlice();
        return $"{ErrName(e.Err)}/{(int)e.Cause!.Origin()}/{e.Cause.Type()}/{e.Cause.Code()}/{e.Cause.Info()}/{Hx(payload)}/{Full(e.Dst)}/{Full(e.Offender)}/{(ulong)e.NetProto}";
    }

    /// <summary>Every counter of a stats object in field order (udpStatValues).</summary>
    internal static string StatValues(object v)
    {
        var out_ = new List<string>();
        Walk(out_, v);
        return string.Join("/", out_);
    }

    private static void Walk(List<string> out_, object v)
    {
        foreach (FieldInfo fi in v.GetType().GetFields(BindingFlags.Public | BindingFlags.Instance).OrderBy(f => f.MetadataToken))
        {
            object? f = fi.GetValue(v);
            if (fi.FieldType == typeof(StatCounter))
            {
                out_.Add(((StatCounter)f!).Value().ToString(CultureInfo.InvariantCulture));
            }
            else if (f is not null && !fi.FieldType.IsPrimitive && !fi.FieldType.IsEnum && fi.FieldType.Namespace == "Gvx.Tcpip")
            {
                Walk(out_, f);
            }
        }
    }

    private sealed class Slot
    {
        public IEndpoint Ep = null!;
        public Queue Wq = null!;
        public int Kind;
    }

    private sealed class World
    {
        public Stack S = null!;
        public ManualClock Clock = null!;
        public List<string> Log = [];
        public ChanLink[] Links = [];
        public Slot?[] Slots = new Slot?[6];
        public List<Slot> All = [];
        public string? PendingLog;

        public void NewSlot(int i, IEndpoint ep, Queue wq, int kind)
        {
            var sl = new Slot { Ep = ep, Wq = wq, Kind = kind };
            Slots[i] = sl;
            All.Add(sl);
            List<string> log = Log;
            wq.EventRegister(Entry.NewFunctionEntry((EventMask)0xffff, m => log.Add($"ev{i}:{(ulong)m:x}")));
        }

        public void Settle()
        {
            Clock.RunImmediatelyScheduledJobs();
            for (int i = 0; i < Links.Length; i++)
            {
                foreach (string o in Links[i].Written)
                {
                    Log.Add($"out{i + 1}:{o}");
                }
                Links[i].Written.Clear();
            }
            PendingLog = Log.Count > 0 ? string.Join(",", Log) : null;
            Log.Clear();
        }
    }

    private static byte[] Payload(string s)
    {
        if (s.StartsWith('z'))
        {
            int size = int.Parse(s[1..], CultureInfo.InvariantCulture);
            byte[] b = new byte[size];
            for (int i = 0; i < size; i++)
            {
                b[i] = (byte)(i * 7 + size);
            }
            return b;
        }
        return Unhex(s);
    }

    [Fact]
    public void Golden()
    {
        var w = new World();
        TcpipGolden.Handler Op(Func<string[], string> f) => fields =>
        {
            if (w.PendingLog is not null)
            {
                return "<log Go did not print: " + w.PendingLog + ">";
            }
            string res = f(fields);
            if (fields[0] != "ustack" && fields[0] != "ustats")
            {
                w.Settle();
            }
            return res;
        };
        Slot Sl(string[] f) => w.Slots[L(f[1])]!;

        Replay("udp", "udp.txt", 7000, new()
        {
            ["ustack"] = Op(f =>
            {
                ulong sc = U(f[1]);
                w.Clock = ManualClock.NewManualClock();
                w.Log = [];
                w.Slots = new Slot?[6];
                w.All = [];
                w.PendingLog = null;
                w.S = Stack.New(new Gvx.Tcpip.Stack.Options
                {
                    NetworkProtocols = [Ipv4.NewProtocol],
                    TransportProtocols = [Udp.NewProtocol, Icmp.NewProtocol4, Icmp.NewProtocol6],
                    Clock = w.Clock,
                    HandleLocal = Bool(f[2]),
                    RandSource = new SplitMixSource(sc),
                    SecureRNG = new IpTestReader(sc + 1000),
                    RawFactory = new EndpointFactory(),
                });
                w.Links =
                [
                    new ChanLink(new LinkAddress([2, 0, 0, 0, 0, 1]), LinkEndpointCapabilities.CapabilityNone),
                    new ChanLink(new LinkAddress([2, 0, 0, 0, 0, 2]), LinkEndpointCapabilities.CapabilityNone),
                ];
                for (int i = 0; i < w.Links.Length; i++)
                {
                    Assert.Null(w.S.CreateNIC((NICID)(i + 1), w.Links[i]));
                }
                Assert.Null(w.S.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = H.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(UdpAddrs[0], 24) }, default));
                Assert.Null(w.S.AddProtocolAddress((NICID)2, new ProtocolAddress { Protocol = H.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(UdpAddrs[2], 24) }, default));
                w.S.SetRouteTable(
                [
                    new TcpipRoute { Destination = new AddressWithPrefix(UdpAddrs[0], 24).Subnet(), NIC = (NICID)1 },
                    new TcpipRoute { Destination = new AddressWithPrefix(UdpAddrs[2], 24).Subnet(), NIC = (NICID)2 },
                    new TcpipRoute { Destination = new AddressWithPrefix(Address.AddrFrom4(0, 0, 0, 0), 0).Subnet(), Gateway = Address.AddrFrom4(10, 0, 0, 254), NIC = (NICID)1 },
                ]);
                w.S.SetICMPLimit(1000);
                w.S.SetICMPBurst(1000);
                if (Bool(f[3]))
                {
                    Stack s = w.S;
                    var fwd = Forwarder.NewForwarder(s, req =>
                    {
                        TransportEndpointID id = req.ID();
                        if (id.LocalPort != 7)
                        {
                            return false;
                        }
                        int free = Array.FindIndex(w.Slots, x => x is null);
                        if (free < 0)
                        {
                            w.Log.Add($"fwd:{id.RemotePort}:full");
                            req.Release();
                            return true;
                        }
                        var wq = new Queue();
                        Error? err = req.CreateEndpoint(wq, out IEndpoint? ep);
                        w.Log.Add($"fwd:{id.RemotePort}:{free}:{ErrName(err)}");
                        if (err is null)
                        {
                            w.NewSlot(free, ep!, wq, KindUDP4);
                        }
                        return true;
                    });
                    s.SetTransportProtocolHandler(Udp.ProtocolNumber, fwd.HandlePacket);
                }
                return "ok";
            }),
            ["ulog"] = fields =>
            {
                string? got = w.PendingLog;
                w.PendingLog = null;
                return got ?? "<no log>";
            },
            ["unew"] = Op(f =>
            {
                int slot = (int)L(f[1]);
                int kind = (int)L(f[2]);
                w.Slots[slot]?.Ep.Close();
                w.Slots[slot] = null;
                var wq = new Queue();
                IEndpoint? ep;
                Error? err = kind switch
                {
                    KindUDP4 => w.S.NewEndpoint(Udp.ProtocolNumber, H.IPv4ProtocolNumber, wq, out ep),
                    KindUDP6 => w.S.NewEndpoint(Udp.ProtocolNumber, H.IPv6ProtocolNumber, wq, out ep),
                    KindICMP4 => w.S.NewEndpoint(Icmp.ProtocolNumber4, H.IPv4ProtocolNumber, wq, out ep),
                    KindICMP6 => w.S.NewEndpoint(Icmp.ProtocolNumber6, H.IPv6ProtocolNumber, wq, out ep),
                    KindRawUDP => w.S.NewRawEndpoint(Udp.ProtocolNumber, H.IPv4ProtocolNumber, wq, true, out ep),
                    KindRawICMP => w.S.NewRawEndpoint(Icmp.ProtocolNumber4, H.IPv4ProtocolNumber, wq, true, out ep),
                    KindRawUnassoc => w.S.NewRawEndpoint(H.UDPProtocolNumber, H.IPv4ProtocolNumber, wq, false, out ep),
                    7 => w.S.NewEndpoint(Icmp.ProtocolNumber4, H.IPv6ProtocolNumber, wq, out ep),
                    8 => w.S.NewEndpoint((TransportProtocolNumber)99, H.IPv4ProtocolNumber, wq, out ep),
                    _ => w.S.NewRawEndpoint(Icmp.ProtocolNumber6, H.IPv4ProtocolNumber, wq, true, out ep),
                };
                string res = ErrName(err);
                if (err is null)
                {
                    w.NewSlot(slot, ep!, wq, kind);
                    ApplyFlags(ep!.SocketOptions(), (int)L(f[3]));
                    res += " " + Info(ep!);
                }
                return res;
            }),
            ["ubind"] = Op(f =>
            {
                Slot sl = Sl(f);
                Error? err = sl.Ep.Bind(new FullAddress { NIC = (NICID)L(f[4]), Addr = UdpAddrs[L(f[2])], Port = (ushort)L(f[3]) });
                sl.Ep.GetLocalAddress(out FullAddress la);
                return $"{ErrName(err)} {Full(la)} {Info(sl.Ep)}";
            }),
            ["uconn"] = Op(f =>
            {
                Slot sl = Sl(f);
                Error? err = sl.Ep.Connect(new FullAddress { NIC = (NICID)L(f[4]), Addr = UdpAddrs[L(f[2])], Port = (ushort)L(f[3]) });
                Error? rerr = sl.Ep.GetRemoteAddress(out FullAddress ra);
                return $"{ErrName(err)} {Full(ra)} {ErrName(rerr)} {Info(sl.Ep)}";
            }),
            ["udisc"] = Op(f =>
            {
                Slot sl = Sl(f);
                Error? err = sl.Ep.Disconnect();
                return $"{ErrName(err)} {Info(sl.Ep)}";
            }),
            ["ushut"] = Op(f => ErrName(Sl(f).Ep.Shutdown((ShutdownFlags)L(f[2])))),
            ["uclose"] = Op(f =>
            {
                Slot sl = Sl(f);
                sl.Ep.Close();
                if (Bool(f[2]))
                {
                    w.Slots[L(f[1])] = null;
                }
                return Info(sl.Ep);
            }),
            ["uwrite"] = Op(f =>
            {
                Slot sl = Sl(f);
                FullAddress? to = null;
                if (f[2] != "-")
                {
                    string[] t = f[2].Split('/');
                    to = new FullAddress { Addr = UdpAddrs[L(t[0])], Port = (ushort)L(t[1]), NIC = (NICID)L(t[2]) };
                }
                byte[] data = Payload(f[4]);
                Error? err = sl.Ep.Write(new BytesPayloader(data), new WriteOptions { To = to, More = Bool(f[3]) }, out long n);
                return $"{n} {ErrName(err)}";
            }),
            ["uread"] = Op(f =>
            {
                Slot sl = Sl(f);
                bool peek = Bool(f[2]);
                bool needAddr = Bool(f[3]);
                byte[] buf = new byte[L(f[4])];
                var sw = new SliceWriter(buf);
                Error? err = sl.Ep.Read(sw, new ReadOptions { Peek = peek, NeedRemoteAddr = needAddr }, out ReadResult res);
                string out_ = ErrName(err);
                if (err is null || res.Total != 0)
                {
                    out_ += $" {res.Count}/{res.Total} {Full(res.RemoteAddr)} {CM(res.ControlMessages)} {Hx(buf.AsSpan(0, (int)res.Count))}";
                }
                return out_;
            }),
            ["uin"] = Op(f =>
            {
                PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(Unhex(f[2])) });
                w.Links[L(f[1]) - 1].Disp!.DeliverNetworkPacket(H.IPv4ProtocolNumber, pkt);
                pkt.DecRef();
                return "ok";
            }),
            ["uopt"] = Op(f => Opt(w, Sl(f), (int)L(f[2]), Bool(f[3]), L(f[4]), L(f[5]))),
            ["uaddr"] = Op(f =>
            {
                Slot sl = Sl(f);
                Error? lerr = sl.Ep.GetLocalAddress(out FullAddress la);
                Error? rerr = sl.Ep.GetRemoteAddress(out FullAddress ra);
                return $"{Full(la)} {ErrName(lerr)} {Full(ra)} {ErrName(rerr)} {Info(sl.Ep)} {(ulong)sl.Ep.Readiness((EventMask)0xffff):x}";
            }),
            ["uerr"] = Op(f =>
            {
                SocketOptions ops = Sl(f).Ep.SocketOptions();
                return Bool(f[2]) ? ErrName(ops.GetLastError()) : SockErr(ops.DequeueErr());
            }),
            ["upre"] = Op(f =>
            {
                Slot sl = Sl(f);
                if (sl.Ep is not IEndpointWithPreflight p)
                {
                    return "none";
                }
                FullAddress? to = f[2] == "-" ? null : new FullAddress { Addr = UdpAddrs[1], Port = (ushort)L(f[2]) };
                Error? err = p.Preflight(new WriteOptions { To = to });
                return $"{ErrName(err)} {Info(sl.Ep)}";
            }),
            ["uadvance"] = Op(f =>
            {
                w.Clock.Advance(new Duration(L(f[1])));
                return "ok";
            }),
            ["ustats"] = Op(_ =>
            {
                Gvx.Tcpip.Stats gs = w.S.Stats();
                var st = new List<string> { StatValues(gs.UDP), StatValues(gs.ICMP.V4), gs.DroppedPackets.Value().ToString(CultureInfo.InvariantCulture) };
                foreach (Slot sl in w.All)
                {
                    st.Add(StatValues(sl.Ep.Stats()));
                }
                foreach (Slot sl in w.All)
                {
                    sl.Ep.Close();
                }
                w.S.Destroy();
                return string.Join(" ", st);
            }),
        });
    }

    /// <summary>Sets the receive options a new endpoint starts with (udpApplyFlags).</summary>
    private static void ApplyFlags(SocketOptions ops, int flags)
    {
        ops.SetReceiveTOS((flags & 1) != 0);
        ops.SetReceiveTTL((flags & 2) != 0);
        ops.SetReceivePacketInfo((flags & 4) != 0);
        ops.SetReceiveOriginalDstAddress((flags & 8) != 0);
        ops.SetIPv4RecvError((flags & 16) != 0);
        ops.SetReusePort((flags & 32) != 0);
        ops.SetBroadcast((flags & 64) != 0);
    }

    private static string Opt(World w, Slot sl, int i, bool v, long a, long b)
    {
        SocketOptions ops = sl.Ep.SocketOptions();
        switch (i)
        {
            case 0:
                ops.SetBroadcast(v);
                return "";
            case 1:
                ops.SetReceiveTOS(v);
                return "";
            case 2:
                ops.SetReceiveTTL(v);
                return "";
            case 3:
                ops.SetReceivePacketInfo(v);
                return "";
            case 4:
                ops.SetReceiveOriginalDstAddress(v);
                return "";
            case 5:
                ops.SetNoChecksum(v);
                return "";
            case 6:
                ops.SetReuseAddress(v);
                return "";
            case 7:
                ops.SetReusePort(v);
                return "";
            case 8:
                ops.SetMulticastLoop(v);
                return "";
            case 9:
                ops.SetIPv4RecvError(v);
                return "";
            case 10:
                ops.SetV6Only(v);
                return "";
            case 11:
                ops.SetReceiveBufferSize(a, true);
                return ops.GetReceiveBufferSize().ToString(CultureInfo.InvariantCulture);
            case 12:
                ops.SetSendBufferSize(a, true);
                return ops.GetSendBufferSize().ToString(CultureInfo.InvariantCulture);
            case 13:
                return $"{a} {ErrName(ops.SetBindToDevice((int)a))}";
            case 14:
            case 15:
                return $"{a} {b} {ErrName(sl.Ep.SetSockOptInt((SockOptInt)a, b))}";
            case 16:
            {
                Error? err = sl.Ep.GetSockOptInt((SockOptInt)a, out long got);
                return $"{a} {got} {ErrName(err)}";
            }
            case 17:
            {
                if (sl.Ep.State() == (uint)Gvx.Tcpip.Transport.DatagramEndpointState.DatagramEndpointStateClosed)
                {
                    return "closed";
                }
                Address ga = UdpAddrs[a];
                Error? err = v
                    ? sl.Ep.SetSockOpt(new AddMembershipOption { NIC = (NICID)b, MulticastAddr = ga })
                    : sl.Ep.SetSockOpt(new RemoveMembershipOption { NIC = (NICID)b, MulticastAddr = ga });
                return $"{ga} {b} {ErrName(err)}";
            }
            default:
            {
                Error? err = a switch
                {
                    0 => sl.Ep.SetSockOpt(new MulticastInterfaceOption { NIC = (NICID)b }),
                    1 => sl.Ep.SetSockOpt(new SocketDetachFilterOption()),
                    _ => sl.Ep.GetSockOpt(new ICMPv6Filter()),
                };
                return ErrName(err);
            }
        }
    }
}
