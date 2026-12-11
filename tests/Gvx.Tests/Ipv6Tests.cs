// Differential tests for pkg/tcpip/network/ipv6, replaying
// tests/golden/ipv6/ipv6.txt from oracle/golden_ipv6.go.

using System.Buffers.Binary;
using System.Globalization;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Ipv6;
using Gvx.Tcpip.Ports;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using static Gvx.Tests.TcpipGolden;
using H = Gvx.Tcpip.Header.Header;
using Ip6Options = Gvx.Tcpip.Network.Ipv6.Options;
using StackRoute = Gvx.Tcpip.Stack.Route;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Tests;

/// <summary>Logs the events of one SLAAC address (ip6AddrDisp).</summary>
internal sealed class Ip6AddrDisp(AddressWithPrefix addr, List<string> log) : IAddressDispatcher
{
    public void OnChanged(AddressLifetimes lifetimes, AddressAssignmentState state)
    {
        lock (log)
        {
            log.Add($"adch:{addr}:{Ip6NDPDisp.Lifetimes(lifetimes)}:{state.String()}");
        }
    }

    public void OnRemoved(AddressRemovalReason reason)
    {
        lock (log)
        {
            log.Add($"adrm:{addr}:{reason.String()}");
        }
    }
}

/// <summary>Logs NDP events (ip6NDPDisp).</summary>
internal sealed class Ip6NDPDisp(List<string> log, bool addrDisp) : INDPDispatcher
{
    private static string I(long v) => v.ToString(CultureInfo.InvariantCulture);

    internal static string Sub(Subnet s) => $"{s.ID()}/{I(s.Prefix())}";

    internal static string Lifetimes(AddressLifetimes l) =>
        $"{B(l.Deprecated)}/{I(l.PreferredUntil.Sub(default).Nanoseconds())}/{I(l.ValidUntil.Sub(default).Nanoseconds())}";

    internal static string DADResult(DADResult r) => r switch
    {
        DADSucceeded => "ok",
        DADAborted => "aborted",
        DADError e => "error/" + e.Err.GetType().Name,
        DADDupAddrDetected d => "dup/" + d.HolderLinkAddress,
        _ => throw new InvalidOperationException($"unknown DAD result {r.GetType().Name}"),
    };

    private void Add(string s)
    {
        lock (log)
        {
            log.Add(s);
        }
    }

    public void OnDuplicateAddressDetectionResult(NICID nicID, Address addr, DADResult result) =>
        Add($"dad:{I((int)nicID)}:{addr}:{DADResult(result)}");

    public void OnOffLinkRouteUpdated(NICID nicID, Subnet dest, Address router, NDPRoutePreference prf) =>
        Add($"olr:{I((int)nicID)}:{Sub(dest)}:{router}:{I((byte)prf)}");

    public void OnOffLinkRouteInvalidated(NICID nicID, Subnet dest, Address router) =>
        Add($"oli:{I((int)nicID)}:{Sub(dest)}:{router}");

    public void OnOnLinkPrefixDiscovered(NICID nicID, Subnet prefix) => Add($"opd:{I((int)nicID)}:{Sub(prefix)}");

    public void OnOnLinkPrefixInvalidated(NICID nicID, Subnet prefix) => Add($"opi:{I((int)nicID)}:{Sub(prefix)}");

    public IAddressDispatcher? OnAutoGenAddress(NICID nicID, AddressWithPrefix addr)
    {
        Add($"aga:{I((int)nicID)}:{addr}");
        return addrDisp ? new Ip6AddrDisp(addr, log) : null;
    }

    public void OnAutoGenAddressDeprecated(NICID nicID, AddressWithPrefix addr) => Add($"agd:{I((int)nicID)}:{addr}");

    public void OnAutoGenAddressInvalidated(NICID nicID, AddressWithPrefix addr) => Add($"agi:{I((int)nicID)}:{addr}");

    public void OnRecursiveDNSServerOption(NICID nicID, List<Address>? addrs, Duration lifetime) =>
        Add($"rdnss:{I((int)nicID)}:{string.Join(";", addrs ?? [])}:{I(lifetime.Nanoseconds())}");

    public void OnDNSSearchListOption(NICID nicID, List<string>? names, Duration lifetime) =>
        Add($"dnssl:{I((int)nicID)}:{string.Join(";", names ?? [])}:{I(lifetime.Nanoseconds())}");

    public void OnDHCPv6Configuration(NICID nicID, DHCPv6ConfigurationFromNDPRA configuration) =>
        Add($"dhcp:{I((int)nicID)}:{configuration.String()}");
}

public class Ipv6Tests
{
    private static readonly Address[] Ip6Addrs =
    [
        A("fe80::1"), A("fe80::2"), A("2001:db8:1::1"), A("2001:db8:2::2"), A("2001:db8:1::5"), A("2001:db8:2::7"),
        A("::"), A("::1"), A("ff02::1"), A("ff02::1:ff00:1"), A("ff0e::101"), A("2001:db8:9::9"), A("::ffff:10.0.0.1"),
        A("fe80::99"), A("ff02::2"), A("ff05::1:3"), A("ff01::5"), A("2001:db8:1::99"), A("ff02::1:ff00:2"),
        A("2001:db8:3::1"), A("2001:db8:3::2"), A("2001:db8:1::fe"), A("fe80::ff:fe00:1"), A("2001:db8:a::ff:fe00:1"),
    ];

    private static readonly LinkAddress[] Ip6Macs = [new([2, 0, 0, 0, 0, 1]), new([2, 0, 0, 0, 0, 2])];

    private static Address A(string s) => Address.AddrFrom16(System.Net.IPAddress.Parse(s).GetAddressBytes());

    private static string ErrName(Error? e) => e is null ? "nil" : e.GetType().Name;

    private static string I(long v) => v.ToString(CultureInfo.InvariantCulture);

    private sealed class World
    {
        public Stack S = null!;
        public ManualClock Clock = null!;
        public List<string> Log = [];
        public ChanLink[] Links = [];
        public IpTestMcastDisp MDisp = null!;
        public string? PendingLog;
        public bool MldOn;
        public byte DadN;

        public void Settle()
        {
            Clock.RunImmediatelyScheduledJobs();
            lock (Log)
            {
                for (int i = 0; i < Links.Length; i++)
                {
                    lock (Links[i].Written)
                    {
                        foreach (string o in Links[i].Written)
                        {
                            Log.Add($"out{i + 1}:{o}");
                        }
                        Links[i].Written.Clear();
                    }
                }
                Log.Sort(StringComparer.Ordinal);
                PendingLog = Log.Count > 0 ? string.Join(",", Log) : null;
                Log.Clear();
            }
        }
    }

    private static NDPConfigurations ParseConfigs(string s)
    {
        string[] c = s.Split(',');
        return new NDPConfigurations
        {
            MaxRtrSolicitations = (byte)L(c[0]),
            RtrSolicitationInterval = new Duration(L(c[1])),
            MaxRtrSolicitationDelay = new Duration(L(c[2])),
            HandleRAs = (HandleRAsConfiguration)L(c[3]),
            DiscoverDefaultRouters = Bool(c[4]),
            DiscoverMoreSpecificRoutes = Bool(c[5]),
            DiscoverOnLinkPrefixes = Bool(c[6]),
            AutoGenGlobalAddresses = Bool(c[7]),
            AutoGenAddressConflictRetries = (byte)L(c[8]),
            AutoGenTempGlobalAddresses = Bool(c[9]),
            MaxTempAddrValidLifetime = new Duration(L(c[10])),
            MaxTempAddrPreferredLifetime = new Duration(L(c[11])),
            RegenAdvanceDuration = new Duration(L(c[12])),
        };
    }

    private static string CoreRoute(StackRoute r)
    {
        RouteInfo f = r.Fields();
        return $"{r.LocalAddress()}>{r.RemoteAddress()}/{r.NextHop()}/{I((int)r.OutgoingNIC())}/{I((int)r.NICID())}/{I((byte)f.Loop)}/{B(r.IsOutboundBroadcast())}";
    }

    private static string Addresses(Stack s, NICID nic)
    {
        Assert.Null(s.GetNetworkEndpoint(nic, H.IPv6ProtocolNumber, out INetworkEndpoint? ep));
        List<string> out_ = ((IAddressableEndpoint)ep!).AddressInfos().Select(a => $"{a.AddressWithPrefix}/{B(a.Permanent)}").ToList();
        out_.Sort(StringComparer.Ordinal);
        return out_.Count == 0 ? "-" : string.Join(",", out_);
    }

    private static void Deliver(World w, long nic, PacketType pt, string hex)
    {
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(Unhex(hex)) });
        pkt.PktType = pt;
        w.Links[nic - 1].Disp!.DeliverNetworkPacket(H.IPv6ProtocolNumber, pkt);
        pkt.DecRef();
    }

    [Fact]
    public void Golden()
    {
        var w = new World();
        var nft = new IpNftGolden();
        TcpipGolden.Handler Op(Func<string[], string> f) => fields =>
        {
            if (w.PendingLog is not null)
            {
                return "<log Go did not print: " + w.PendingLog + ">";
            }
            if (fields[0] != "6stack" && fields[0] != "6stats")
            {
                w.Clock.Advance(new Duration(L(fields[1])));
            }
            string res = f(fields);
            if (fields[0] != "6stats")
            {
                w.Settle();
            }
            return res;
        };

        Replay("ipv6", "ipv6.txt", 7000, new()
        {
            ["6stack"] = Op(f =>
            {
                w.S?.Destroy();
                ulong sc = (ulong)L(f[1]);
                w.Clock = ManualClock.NewManualClock();
                w.Log = [];
                w.MDisp = new IpTestMcastDisp(w.Log);
                w.MldOn = Bool(f[2]);
                w.DadN = (byte)L(f[3]);
                List<string> log = w.Log;
                var opts = new Ip6Options
                {
                    NDPConfigs = ParseConfigs(f[16]),
                    AutoGenLinkLocal = Bool(f[5]),
                    NDPDisp = new Ip6NDPDisp(log, Bool(f[9])),
                    MLD = new MLDOptions { Enabled = w.MldOn },
                    DADConfigs = new DADConfigurations { DupAddrDetectTransmits = w.DadN, RetransmitTimer = new Duration(L(f[4])) },
                    AllowExternalLoopbackTraffic = Bool(f[10]),
                };
                if (Bool(f[11]))
                {
                    opts.OpaqueIIDOpts = new OpaqueInterfaceIdentifierOptions
                    {
                        NICNameFromID = (id, _) => $"nic{(int)id}",
                        SecretKey = "0123456789abcdef"u8.ToArray(),
                    };
                }
                if (Bool(f[12]))
                {
                    opts.TempIIDSeed = [1, 2, 3, 4, 5, 6, 7, 8, 9];
                }
                w.S = Stack.New(new Gvx.Tcpip.Stack.Options
                {
                    NetworkProtocols = [Ipv6.NewProtocolWithOptions(opts)],
                    TransportProtocols = [_ => new IpTestTransport(log, IpTestTransport.Proto6)],
                    Clock = w.Clock,
                    HandleLocal = Bool(f[6]),
                    RandSource = new SplitMixSource(sc),
                    SecureRNG = new IpTestReader(sc + 1000),
                });
                LinkEndpointCapabilities caps = Bool(f[7]) ? LinkEndpointCapabilities.CapabilityResolutionRequired : LinkEndpointCapabilities.CapabilityNone;
                w.Links = [new ChanLink(Ip6Macs[0], caps), new ChanLink(Ip6Macs[1], caps)];
                void Step()
                {
                    w.Clock.RunImmediatelyScheduledJobs();
                    w.Clock.Advance(Duration.Microsecond);
                }
                for (int i = 0; i < w.Links.Length; i++)
                {
                    Assert.Null(w.S.CreateNIC((NICID)(i + 1), w.Links[i]));
                    Step();
                }
                void Add(int nic, Address a)
                {
                    Assert.Null(w.S.AddProtocolAddress((NICID)nic, new ProtocolAddress { Protocol = H.IPv6ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(a, 64) }, default));
                    Step();
                }
                if (Bool(f[13]))
                {
                    Add(1, Ip6Addrs[2]);
                }
                if (Bool(f[14]))
                {
                    Add(2, Ip6Addrs[3]);
                }
                if (Bool(f[15]))
                {
                    Add(1, Ip6Addrs[0]);
                }
                w.S.SetRouteTable(
                [
                    new TcpipRoute { Destination = new AddressWithPrefix(Ip6Addrs[2], 64).Subnet(), NIC = (NICID)1 },
                    new TcpipRoute { Destination = new AddressWithPrefix(Ip6Addrs[3], 64).Subnet(), NIC = (NICID)2 },
                    new TcpipRoute { Destination = H.IPv6LinkLocalPrefix.Subnet(), NIC = (NICID)1 },
                    new TcpipRoute { Destination = H.IPv6EmptySubnet, Gateway = Ip6Addrs[21], NIC = (NICID)1 },
                ]);
                Assert.Null(w.S.RegisterTransportEndpoint([H.IPv6ProtocolNumber], IpTestTransport.Proto6, new TransportEndpointID(80, default, 0, default),
                    new IpTestEndpoint("e80", log), default(Flags), 0));
                if (Bool(f[8]))
                {
                    Assert.Null(w.S.RegisterRawTransportEndpoint(H.IPv6ProtocolNumber, IpTestTransport.Proto6, new IpTestRaw("r250", log)));
                }
                return "ok";
            }),
            ["6nftinit"] = f => nft.Init(w.S, w.Clock, f),
            ["6nft"] = f => nft.Chain(f),
            ["6in"] = Op(f =>
            {
                Deliver(w, L(f[2]), (PacketType)L(f[3]), f[4]);
                return "ok";
            }),
            ["6frag"] = Op(f =>
            {
                if (f[3] != "-")
                {
                    foreach (string h in f[3].Split(','))
                    {
                        Deliver(w, L(f[2]), 0, h);
                    }
                }
                return "ok";
            }),
            ["6write"] = Op(f =>
            {
                int li = (int)L(f[3]);
                Address local = li != 6 ? Ip6Addrs[li] : default;
                return Write(w, Ip6Addrs[L(f[2])], local, (int)L(f[4]), (byte)L(f[5]), (byte)L(f[6]), (ushort)L(f[7]), Bool(f[8]));
            }),
            ["6hdr"] = Op(f =>
            {
                Error? err = w.S.FindRoute(0, default, Ip6Addrs[L(f[2])], H.IPv6ProtocolNumber, false, out StackRoute? rt);
                if (err is not null)
                {
                    return ErrName(err);
                }
                PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = rt!.MaxHeaderLength(), Payload = Gvx.Buffer.MakeWithData(Unhex(f[3])) });
                Error? werr = rt.WriteHeaderIncludedPacket(pkt);
                pkt.DecRef();
                rt.Release();
                return ErrName(werr);
            }),
            ["6advance"] = Op(f =>
            {
                w.Clock.Advance(new Duration(L(f[2])));
                return "ok";
            }),
            ["6group"] = Op(f =>
            {
                var nic = (NICID)L(f[2]);
                Address ga = A(f[3]);
                return ErrName(Bool(f[4]) ? w.S.JoinGroup(H.IPv6ProtocolNumber, nic, ga) : w.S.LeaveGroup(H.IPv6ProtocolNumber, nic, ga));
            }),
            ["6mldver"] = Op(f =>
            {
                Assert.Null(w.S.GetNetworkEndpoint((NICID)L(f[2]), H.IPv6ProtocolNumber, out INetworkEndpoint? ep));
                return I((long)((IMLDEndpoint)ep!).SetMLDVersion((MLDVersion)L(f[3])));
            }),
            ["6noop"] = Op(_ => "ok"),
            ["6fwd"] = Op(f =>
            {
                Error? err = w.S.SetNICForwarding((NICID)L(f[2]), H.IPv6ProtocolNumber, Bool(f[3]), out bool prev);
                return $"{B(prev)} {ErrName(err)}";
            }),
            ["6mfwd"] = Op(f =>
            {
                Error? err = w.S.SetNICMulticastForwarding((NICID)L(f[2]), H.IPv6ProtocolNumber, Bool(f[3]), out bool prev);
                return $"{B(prev)} {ErrName(err)}";
            }),
            ["6mcast"] = Op(f =>
            {
                if (Bool(f[3]))
                {
                    Error? err = w.S.EnableMulticastForwardingForProtocol(H.IPv6ProtocolNumber, Bool(f[2]) ? w.MDisp : null, out bool was);
                    return $"{B(was)} {ErrName(err)}";
                }
                return ErrName(w.S.DisableMulticastForwardingForProtocol(H.IPv6ProtocolNumber));
            }),
            ["6mroute"] = Op(f =>
            {
                var key = new UnicastSourceAndMulticastDestination(A(f[2]), A(f[3]));
                if (L(f[7]) < 2)
                {
                    return ErrName(w.S.AddMulticastRoute(H.IPv6ProtocolNumber, key, new MulticastRoute
                    {
                        ExpectedInputInterface = (NICID)L(f[4]),
                        OutgoingInterfaces = [new MulticastRouteOutgoingInterface((NICID)L(f[5]), (byte)L(f[6]))],
                    }));
                }
                Error? err = w.S.MulticastRouteLastUsedTime(H.IPv6ProtocolNumber, key, out MonotonicTime t);
                string res = $"{I(t.Sub(default).Nanoseconds())} {ErrName(err)}";
                if (Bool(f[8]))
                {
                    res += " " + ErrName(w.S.RemoveMulticastRoute(H.IPv6ProtocolNumber, key));
                }
                return res;
            }),
            ["6addr"] = Op(f =>
            {
                var nic = (NICID)L(f[2]);
                Address a = A(f[3]);
                return ErrName(Bool(f[4])
                    ? w.S.AddProtocolAddress(nic, new ProtocolAddress { Protocol = H.IPv6ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(a, 64) },
                        new AddressProperties { PEB = (PrimaryEndpointBehavior)L(f[5]) })
                    : w.S.RemoveAddress(nic, a));
            }),
            ["6up"] = Op(f => ErrName(Bool(f[3]) ? w.S.EnableNIC((NICID)L(f[2])) : w.S.DisableNIC((NICID)L(f[2])))),
            ["6mtu"] = Op(f =>
            {
                w.Links[L(f[2]) - 1].SetMTU((uint)L(f[3]));
                return "ok";
            }),
            ["6icmplimit"] = Op(f =>
            {
                w.S.SetICMPLimit(double.Parse(f[2], CultureInfo.InvariantCulture));
                w.S.SetICMPBurst(L(f[3]));
                return "ok";
            }),
            ["6opt"] = Op(f =>
            {
                var nic = (NICID)L(f[2]);
                Assert.Null(w.S.GetNetworkEndpoint(nic, H.IPv6ProtocolNumber, out INetworkEndpoint? ep));
                switch (f[3])
                {
                    case "ttl":
                        Assert.Equal(f[5], ErrName(w.S.SetNetworkProtocolOption(H.IPv6ProtocolNumber, new DefaultTTLOption { Value = (byte)L(f[4]) })));
                        break;
                    case "ndp":
                    {
                        var e = (Gvx.Tcpip.Network.Ipv6.INDPEndpoint)ep!;
                        NDPConfigurations c = e.NDPConfigurations();
                        c.HandleRAs = (HandleRAsConfiguration)L(f[4]);
                        c.AutoGenGlobalAddresses = Bool(f[5]);
                        c.DiscoverOnLinkPrefixes = Bool(f[6]);
                        e.SetNDPConfigurations(c);
                        break;
                    }
                    case "dad":
                        ((IDuplicateAddressDetector)ep!).SetDADConfigurations(new DADConfigurations { DupAddrDetectTransmits = (byte)L(f[4]), RetransmitTimer = new Duration(L(f[5])) });
                        break;
                    default:
                        ((Gvx.Tcpip.Stack.INDPEndpoint)ep!).InvalidateDefaultRouter(A(f[4]));
                        break;
                }
                return "ok";
            }),
            ["6dad"] = Op(f =>
            {
                var nic = (NICID)L(f[2]);
                Address a = A(f[3]);
                List<string> log = w.Log;
                Error? err = w.S.CheckDuplicateAddress(nic, H.IPv6ProtocolNumber, a, res =>
                {
                    lock (log)
                    {
                        log.Add($"check:{I((int)nic)}:{a}:{Ip6NDPDisp.DADResult(res)}");
                    }
                }, out DADCheckAddressDisposition disp);
                return $"{I((long)disp)} {ErrName(err)}";
            }),
            ["6route"] = Op(f =>
            {
                Error? err = w.S.FindRoute((NICID)L(f[2]), default, Ip6Addrs[L(f[3])], H.IPv6ProtocolNumber, false, out StackRoute? rt);
                if (err is not null)
                {
                    return ErrName(err);
                }
                string res = CoreRoute(rt!);
                rt!.Release();
                return res;
            }),
            ["6log"] = _ =>
            {
                string? s = w.PendingLog;
                w.PendingLog = null;
                return s ?? "<no log>";
            },
            ["6stats"] = Op(_ =>
            {
                var st = new List<string>();
                for (int nic = 1; nic <= 2; nic++)
                {
                    Assert.Null(w.S.GetNetworkEndpoint((NICID)nic, H.IPv6ProtocolNumber, out INetworkEndpoint? ep));
                    st.Add(Addresses(w.S, (NICID)nic));
                    st.Add(IpTestStats.Values(ep!.Stats()));
                }
                Gvx.Tcpip.Stats gs = w.S.Stats();
                st.Add(IpTestStats.Values(gs.IP));
                st.Add(IpTestStats.Values(gs.ICMP.V6));
                return string.Join(" ", st);
            }),
        });
        w.S?.Destroy();
    }

    private static string Write(World w, Address dst, Address local, int size, byte ttl, byte tos, ushort exp, bool mloop)
    {
        Error? err = w.S.FindRoute(0, local, dst, H.IPv6ProtocolNumber, mloop, out StackRoute? rt);
        if (err is not null)
        {
            return ErrName(err);
        }
        byte[] data = new byte[size];
        for (int i = 0; i < size; i++)
        {
            data[i] = (byte)i;
        }
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
        {
            ReserveHeaderBytes = rt!.MaxHeaderLength() + 4 + H.IPv6ExperimentHdrLength,
            Payload = Gvx.Buffer.MakeWithData(data),
        });
        Span<byte> th = pkt.TransportHeader().Push(4);
        BinaryPrimitives.WriteUInt16BigEndian(th, 4000);
        BinaryPrimitives.WriteUInt16BigEndian(th[2..], 80);
        pkt.TransportProtocolNumber = IpTestTransport.Proto6;
        Error? werr = rt.WritePacket(new NetworkHeaderParams { Protocol = IpTestTransport.Proto6, TTL = ttl, TOS = tos, ExperimentOptionValue = exp }, pkt);
        pkt.DecRef();
        string res = $"{ErrName(werr)} {rt.LocalAddress()}>{rt.RemoteAddress()}";
        rt.Release();
        return res;
    }
}
