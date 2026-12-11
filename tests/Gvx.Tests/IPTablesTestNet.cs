// The test matchers, targets, table parser, and scenario world of
// oracle/golden_iptables.go. Shared with the benchmarks.

using System.Globalization;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using StackRoute = Gvx.Tcpip.Stack.Route;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Tests;

/// <summary>The test matchers and targets of oracle/golden_iptables.go.</summary>
internal static class IptTest
{
    public sealed record PortMatcher(ushort Lo, ushort Hi) : IMatcher
    {
        public bool Match(Hook hook, PacketBuffer pkt, string inName, string outName, out bool hotdrop)
        {
            hotdrop = false;
            Span<byte> th = pkt.TransportHeader().Slice();
            ushort port;
            switch (pkt.TransportProtocolNumber)
            {
                case H.TCPProtocolNumber:
                    if (th.Length < H.TCPMinimumSize)
                    {
                        hotdrop = true;
                        return false;
                    }
                    port = new TCP(th).DestinationPort();
                    break;
                case H.UDPProtocolNumber:
                    if (th.Length < H.UDPMinimumSize)
                    {
                        hotdrop = true;
                        return false;
                    }
                    port = new UDP(th).DestinationPort();
                    break;
                default:
                    return false;
            }
            return Lo <= port && port <= Hi;
        }
    }

    public sealed record HotdropMatcher(int N) : IMatcher
    {
        public bool Match(Hook hook, PacketBuffer pkt, string inName, string outName, out bool hotdrop)
        {
            hotdrop = pkt.Data().Size() == N;
            return !hotdrop;
        }
    }

    public sealed record StateMatcher(ConnTrackState State) : IMatcher
    {
        public bool Match(Hook hook, PacketBuffer pkt, string inName, string outName, out bool hotdrop)
        {
            hotdrop = false;
            ConnTrackInfo info = default;
            if (!pkt.FillConnTrackInfo(new ConnTrackInfoOpts { FillState = true, UseReplyDir = pkt.IsReplyPacket() }, ref info))
            {
                return false;
            }
            return info.State == State;
        }
    }

    public sealed record ReplyMatcher : IMatcher
    {
        public bool Match(Hook hook, PacketBuffer pkt, string inName, string outName, out bool hotdrop)
        {
            hotdrop = false;
            return pkt.IsReplyPacket();
        }
    }

    public sealed record JumpTarget(int To, bool IsGoto) : ITarget
    {
        public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, StackRoute? r, IAddressableEndpoint? addressEP) =>
            (IsGoto ? RuleVerdict.RuleGoto : RuleVerdict.RuleJump, To);
    }

    public sealed record ContinueTarget : ITarget
    {
        public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, StackRoute? r, IAddressableEndpoint? addressEP) =>
            (RuleVerdict.RuleContinue, 0);
    }

    public sealed record LogTarget(string Tag, List<string> Log) : IInterfaceTarget
    {
        public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, StackRoute? r, IAddressableEndpoint? addressEP) =>
            throw new InvalidOperationException("ActionOnInterfaces must run instead");

        public (RuleVerdict Verdict, int JumpTo) ActionOnInterfaces(PacketBuffer pkt, Hook hook, StackRoute? r, IAddressableEndpoint? addressEP, string inNicName, string outNicName)
        {
            Log.Add($"{Tag}:{(ulong)hook}:{inNicName}:{outNicName}");
            return (RuleVerdict.RuleContinue, 0);
        }
    }

    public sealed record MarkTarget(uint Mark) : ITarget
    {
        public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, StackRoute? r, IAddressableEndpoint? addressEP)
        {
            pkt.SetConnMark(pkt.ConnMark() + Mark);
            return (RuleVerdict.RuleContinue, 0);
        }
    }

    private static string B(bool b) => b ? "true" : "false";

    public static Address Addr(string hex) => hex == "-" ? default : Address.AddrFromSlice(Convert.FromHexString(hex));

    /// <summary>The oracle's splitMixSource.</summary>
    public sealed class SplitMix(ulong s) : Gvx.MathRand.ISource
    {
        private ulong _s = s;

        public void Seed(long seed) => _s = (ulong)seed;

        public long Int63()
        {
            _s += 0x9e3779b97f4a7c15;
            ulong z = _s;
            z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
            z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
            return (long)((z ^ (z >> 31)) >> 1);
        }
    }

    public static int Atoi(string s) => int.Parse(s, CultureInfo.InvariantCulture);

    /// <summary>The table text parser, as iptParseTable.</summary>
    public static Table ParseTable(string spec, bool v6, List<string> log)
    {
        NetworkProtocolNumber proto = v6 ? H.IPv6ProtocolNumber : H.IPv4ProtocolNumber;
        string[] parts = spec.Split('|');
        var rules = new List<Rule>();
        foreach (string rs in parts[0].Split(';'))
        {
            string[] rp = rs.Split('~');
            string[] f = rp[0].Split('.');
            var rule = new Rule
            {
                Filter = new IPHeaderFilter
                {
                    CheckProtocol = f[0] == "1",
                    Protocol = (TransportProtocolNumber)Atoi(f[1]),
                    Dst = Addr(f[2]),
                    DstMask = Addr(f[3]),
                    DstInvert = f[4] == "1",
                    Src = Addr(f[5]),
                    SrcMask = Addr(f[6]),
                    SrcInvert = f[7] == "1",
                    InputInterface = f[8] == "-" ? "" : f[8],
                    InputInterfaceMask = "",
                    InputInterfaceInvert = f[9] == "1",
                    OutputInterface = f[10] == "-" ? "" : f[10],
                    OutputInterfaceMask = "",
                    OutputInterfaceInvert = f[11] == "1",
                },
            };
            if (rp[1] != "-")
            {
                var ms = new List<IMatcher>();
                foreach (string m in rp[1].Split(','))
                {
                    switch (m[0])
                    {
                        case 'p':
                            string[] lh = m[1..].Split('/');
                            ms.Add(new PortMatcher((ushort)Atoi(lh[0]), (ushort)Atoi(lh[1])));
                            break;
                        case 'h':
                            ms.Add(new HotdropMatcher(Atoi(m[1..])));
                            break;
                        case 's':
                            ms.Add(new StateMatcher((ConnTrackState)Atoi(m[1..])));
                            break;
                        case 'r':
                            ms.Add(new ReplyMatcher());
                            break;
                    }
                }
                rule.Matchers = [.. ms];
            }
            string ts = rp[2];
            string arg = ts[1..];
            string[] args = arg.Split('/');
            rule.Target = ts[0] switch
            {
                'A' => new AcceptTarget(proto),
                'D' => new DropTarget(proto),
                'E' => new ErrorTarget(proto),
                'R' => new ReturnTarget(proto),
                'C' => new ContinueTarget(),
                'J' => new JumpTarget(Atoi(arg), false),
                'G' => new JumpTarget(Atoi(arg), true),
                'U' => new UserChainTarget(arg, proto),
                'L' => new LogTarget(arg, log),
                'K' => new MarkTarget((uint)Atoi(arg)),
                'T' => new CTTarget(proto, (ushort)Atoi(arg)),
                'N' => new DNATTarget { Addr = Addr(args[0]), Port = (ushort)Atoi(args[1]), NetworkProtocol = proto, ChangeAddress = args[2] == "1", ChangePort = args[3] == "1" },
                'S' => new SNATTarget { Addr = Addr(args[0]), Port = (ushort)Atoi(args[1]), NetworkProtocol = proto, ChangeAddress = args[2] == "1", ChangePort = args[3] == "1" },
                'X' => new RedirectTarget((ushort)Atoi(arg), proto),
                'M' => new MasqueradeTarget { NetworkProtocol = proto, Ports = new PortOrIdentRange((ushort)Atoi(args[0]), (uint)Atoi(args[1])) },
                _ => throw new InvalidOperationException(ts),
            };
            rules.Add(rule);
        }
        var t = new Table { Rules = [.. rules] };
        string[] b = parts[1].Split('.');
        string[] u = parts[2].Split('.');
        for (int i = 0; i < 5; i++)
        {
            t.BuiltinChains[i] = Atoi(b[i]);
            t.Underflows[i] = Atoi(u[i]);
        }
        return t;
    }

    public static string AddrHex(Address a) => a.Len() == 0 ? "-" : Convert.ToHexStringLower(a.AsSlice());

    public static string TupleStr(ConntrackTuple t) =>
        $"{(ulong)t.NetProto}.{(ulong)t.TransProto}.{AddrHex(t.Src)}.{AddrHex(t.Dst)}.{t.SrcPort}.{t.DstPort}";

    public static string EntryStr(ConntrackEntry e) =>
        $"{e.ID}/{TupleStr(e.Original)}/{TupleStr(e.Reply)}/{e.Status}/{e.Timeout.Nanoseconds()}/{B(e.HasTCPState)}/{e.TCPState}/{e.Mark}";

    public static string Info(PacketBuffer pkt)
    {
        if (!pkt.IsConnTrackConfigured())
        {
            return "-";
        }
        ConnTrackInfo info = default;
        pkt.FillConnTrackInfo(new ConnTrackInfoOpts { FillState = true, FillPseudoID = true, FillExpiration = true, UseReplyDir = pkt.IsReplyPacket() }, ref info);
        return $"{B(pkt.IsReplyPacket())},{B(pkt.IsNATConfigured(NATType.SNAT))},{B(pkt.IsNATConfigured(NATType.DNAT))}," +
            $"{B(pkt.IsNATApplied(NATType.SNAT))},{B(pkt.IsNATApplied(NATType.DNAT))},{(long)info.State},{(byte)info.Direction}," +
            $"{AddrHex(info.SrcAddr)},{AddrHex(info.DstAddr)},{info.SrcPort},{info.DstPort},{(ulong)info.TransProto}," +
            $"{info.Expiration.Nanoseconds()},{info.PseudoID},{pkt.ConnMark()}";
    }

    public static readonly Address[] V4Locals = [Address.AddrFrom4(10, 0, 0, 1), Address.AddrFrom4(192, 168, 1, 1)];
    public static readonly Address[] V4Remotes = [Address.AddrFrom4(10, 0, 0, 2), Address.AddrFrom4(10, 0, 0, 3), Address.AddrFrom4(192, 168, 1, 7), Address.AddrFrom4(8, 8, 8, 8), Address.AddrFrom4(1, 2, 3, 4)];
    public static readonly Address[] V6Locals = [V6(0xfd00, 1), V6(0xfd01, 1)];
    public static readonly Address[] V6Remotes = [V6(0xfd00, 2), V6(0xfd00, 3), V6(0xfd01, 7), V6(0x2001, 8), V6(0x2001, 9)];

    public static Address V6(ushort prefix, byte last)
    {
        Span<byte> b = stackalloc byte[16];
        b[0] = (byte)(prefix >> 8);
        b[1] = (byte)prefix;
        b[15] = last;
        return Address.AddrFrom16(b);
    }

    /// <summary>The world of one scenario: a stack with two NICs and four routes (iptNewWorld).</summary>
    public sealed class World
    {
        public readonly Stack S;
        public readonly ManualClock Clock = ManualClock.NewManualClock();
        public readonly Dictionary<string, StackRoute> Routes = [];
        public readonly List<string> Log = [];

        public World(ulong seed)
        {
            S = Stack.New(new Options
            {
                NetworkProtocols = [_ => new TnProtocol(H.IPv4ProtocolNumber), _ => new TnProtocol(H.IPv6ProtocolNumber)],
                Clock = Clock,
                RandSource = new SplitMix(seed),
                SecureRNG = new MemoryStream(new byte[64]),
            });
            for (int id = 1; id <= 2; id++)
            {
                var l = new ChanLink(new LinkAddress([2, 0, 0, 0, 0, (byte)id]), id == 1 ? LinkEndpointCapabilities.CapabilityTXChecksumOffload : 0);
                Check(S.CreateNICWithOptions((NICID)id, l, new NICOptions { Name = $"eth{id - 1}" }));
                Check(S.AddProtocolAddress((NICID)id, new ProtocolAddress { Protocol = H.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(V4Locals[id - 1], 24) }, default));
                Check(S.AddProtocolAddress((NICID)id, new ProtocolAddress { Protocol = H.IPv6ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(V6Locals[id - 1], 64) }, default));
            }
            S.SetRouteTable(
            [
                new TcpipRoute { Destination = new AddressWithPrefix(V4Remotes[0], 24).Subnet(), NIC = (NICID)1 },
                new TcpipRoute { Destination = new AddressWithPrefix(H.IPv4Any, 0).Subnet(), NIC = (NICID)2, Gateway = V4Remotes[2] },
                new TcpipRoute { Destination = new AddressWithPrefix(V6Remotes[0], 64).Subnet(), NIC = (NICID)1 },
                new TcpipRoute { Destination = new AddressWithPrefix(H.IPv6Any, 0).Subnet(), NIC = (NICID)2, Gateway = V6Remotes[2] },
            ]);
            foreach (bool v6 in (bool[])[false, true])
            {
                for (int nic = 1; nic <= 2; nic++)
                {
                    Address local = (v6 ? V6Locals : V4Locals)[nic - 1];
                    Address remote = (v6 ? V6Remotes : V4Remotes)[nic == 1 ? 0 : 3];
                    Check(S.FindRoute((NICID)nic, local, remote, Proto(v6), false, out StackRoute? rt));
                    Routes[$"{B(v6)}{nic}"] = rt!;
                }
            }
        }

        private static void Check(Error? e)
        {
            if (e is not null)
            {
                throw new InvalidOperationException(e.ToString());
            }
        }

        public IAddressableEndpoint AddressEP(int nic, bool v6)
        {
            Check(S.GetNetworkEndpoint((NICID)nic, Proto(v6), out INetworkEndpoint? ep));
            return (IAddressableEndpoint)ep!;
        }

        public void Destroy()
        {
            foreach (StackRoute r in Routes.Values)
            {
                r.Release();
            }
            S.Destroy();
        }
    }

    /// <summary>The first IPv4 filter table that tests/golden/netfilter sets (nfBenchFilterBlob).</summary>
    public static byte[] NetfilterFilterBlob(IEnumerable<string> golden)
    {
        const string prefix = "> setopt 0 0 64 66696c746572";
        foreach (string line in golden)
        {
            if (line.StartsWith(prefix, StringComparison.Ordinal))
            {
                return Convert.FromHexString(line["> setopt 0 0 64 ".Length..]);
            }
        }
        throw new InvalidOperationException("no filter table in the golden");
    }

    public static NetworkProtocolNumber Proto(bool v6) => v6 ? H.IPv6ProtocolNumber : H.IPv4ProtocolNumber;

    /// <summary>Builds a parsed packet from raw bytes, as iptRun does.</summary>
    public static PacketBuffer MakePacket(byte[] b, bool v6, int nhl, int thl)
    {
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(b) });
        pkt.NetworkProtocolNumber = Proto(v6);
        if (!pkt.NetworkHeader().Consume(nhl, out _) || !pkt.TransportHeader().Consume(thl, out _))
        {
            throw new InvalidOperationException("consume");
        }
        pkt.TransportProtocolNumber = v6 ? (TransportProtocolNumber)b[6] : (TransportProtocolNumber)b[9];
        return pkt;
    }

    /// <summary>Builds an IPv4 TCP or UDP packet as iptBuild does; returns the header lengths too.</summary>
    public static (byte[] B, int Nhl, int Thl) BuildV4(TransportProtocolNumber proto, Address src, Address dst, ushort sport, ushort dport, TCPFlags flags, uint seq, uint ack, int payloadLen)
    {
        int thl = proto == H.TCPProtocolNumber ? H.TCPMinimumSize : H.UDPMinimumSize;
        byte[] b = new byte[H.IPv4MinimumSize + thl + payloadLen];
        Span<byte> trans = b.AsSpan(H.IPv4MinimumSize);
        if (proto == H.TCPProtocolNumber)
        {
            new TCP(trans).Encode(new TCPFields { SrcPort = sport, DstPort = dport, SeqNum = seq, AckNum = ack, DataOffset = (byte)thl, Flags = flags, WindowSize = (ushort)(1000 + sport % 7) });
        }
        else
        {
            new UDP(trans).Encode(new UDPFields { SrcPort = sport, DstPort = dport, Length = (ushort)trans.Length });
        }
        ushort x = H.PseudoHeaderChecksum(proto, src, dst, (ushort)trans.Length);
        ushort csum = (ushort)~Checksum.Calculate(trans, x);
        if (proto == H.TCPProtocolNumber)
        {
            new TCP(trans).SetChecksum(csum);
        }
        else
        {
            new UDP(trans).SetChecksum(csum);
        }
        var ip = new IPv4(b);
        ip.Encode(new IPv4Fields { TotalLength = (ushort)b.Length, TTL = 64, Protocol = (byte)proto, SrcAddr = src, DstAddr = dst, ID = 7 });
        ip.SetChecksum((ushort)~ip.CalculateChecksum());
        return (b, H.IPv4MinimumSize, thl);
    }

    /// <summary>The NAT table of the realistic benchmark (iptBenchNATSpec).</summary>
    public const string BenchNATSpec =
        "1.6.00000000.00000000.0.00000000.00000000.0.-.0.-.0~p22/22~D;" +
        "1.6.00000000.00000000.0.00000000.00000000.0.-.0.-.0~p80/80~N0a000003/8080/1/1;" +
        "0.0.00000000.00000000.0.00000000.00000000.0.-.0.-.0~-~A;" +
        "0.0.00000000.00000000.0.00000000.00000000.0.-.0.-.0~-~A;" +
        "0.0.00000000.00000000.0.00000000.00000000.0.-.0.-.0~-~A;" +
        "0.0.00000000.00000000.0.00000000.00000000.0.-.0.eth1.0~-~M0/0;" +
        "0.0.00000000.00000000.0.00000000.00000000.0.-.0.-.0~-~A;" +
        "0.0.00000000.00000000.0.00000000.00000000.0.-.0.-.0~-~E" +
        "|0.3.-1.4.5|2.3.-1.4.6";

    /// <summary>The filter table of the realistic benchmark (iptBenchFilterSpec).</summary>
    public const string BenchFilterSpec =
        "0.0.00000000.00000000.0.01020304.ffffffff.0.-.0.-.0~-~D;" +
        "1.17.00000000.00000000.0.00000000.00000000.0.-.0.-.0~p53/53~A;" +
        "0.0.00000000.00000000.0.00000000.00000000.0.-.0.-.0~-~A;" +
        "0.0.00000000.00000000.0.00000000.00000000.0.eth0.0.eth1.0~p8080/8080~A;" +
        "0.0.00000000.00000000.0.00000000.00000000.0.-.0.-.0~-~D;" +
        "0.0.00000000.00000000.0.00000000.00000000.0.-.0.-.0~-~A;" +
        "0.0.00000000.00000000.0.00000000.00000000.0.-.0.-.0~-~E" +
        "|-1.0.3.5.-1|-1.2.4.5.-1";

    /// <summary>
    /// A world and packet bytes for the benchmarks. Each run parses a new
    /// packet from the bytes, because NAT rewrites the packet in place.
    /// </summary>
    public sealed class BenchSetup
    {
        public World W = null!;
        public IAddressableEndpoint EP1 = null!;
        public IAddressableEndpoint EP2 = null!;
        public StackRoute R2 = null!;

        /// <summary>Accept-all tables (forced) and an established UDP flow into the host (iptBenchAcceptAll).</summary>
        public static BenchSetup AcceptAll()
        {
            var b = new BenchSetup { W = new World(7) };
            IPTables it = b.W.S.IPTables();
            it.ForceReplaceTable(TableID.FilterID, it.GetTable(TableID.FilterID, false), false);
            (byte[] p, int nhl, int thl) = BuildV4(H.UDPProtocolNumber, V4Remotes[0], V4Locals[0], 1000, 53, default, 0, 0, 32);
            b.Init(p, nhl, thl);
            b.RunIn();
            return b;
        }

        /// <summary>A realistic NAT and filter table and a forwarded, DNATed TCP flow (iptBenchNAT).</summary>
        public static BenchSetup Nat()
        {
            var b = new BenchSetup { W = new World(7) };
            IPTables it = b.W.S.IPTables();
            it.ReplaceTable(TableID.NATID, ParseTable(BenchNATSpec, false, []), false);
            it.ReplaceTable(TableID.FilterID, ParseTable(BenchFilterSpec, false, []), false);
            (byte[] syn, int nhl, int thl) = BuildV4(H.TCPProtocolNumber, V4Remotes[0], V4Remotes[3], 40000, 80, H.TCPFlagSyn, 100, 0, 0);
            b.Init(syn, nhl, thl);
            if (!b.RunFwd())
            {
                throw new InvalidOperationException("SYN dropped");
            }
            (byte[] ack, _, _) = BuildV4(H.TCPProtocolNumber, V4Remotes[0], V4Remotes[3], 40000, 80, H.TCPFlagAck, 101, 0, 64);
            b.Init(ack, nhl, thl);
            return b;
        }

        /// <summary>
        /// A UDP flow from 10.0.0.3:1234 to port 7050 of the first local
        /// address, with tables that setTables installs (nfBench of
        /// oracle/bench_netfilter_test.go).
        /// </summary>
        public static BenchSetup Udp7050(Action<Gvx.Tcpip.Stack.Stack> setTables)
        {
            var b = new BenchSetup { W = new World(7) };
            setTables(b.W.S);
            (byte[] p, int nhl, int thl) = BuildV4(H.UDPProtocolNumber, Address.AddrFrom4(10, 0, 0, 3), V4Locals[0], 1234, 7050, default, 0, 0, 32);
            b.Init(p, nhl, thl);
            if (!b.RunIn())
            {
                throw new InvalidOperationException("dropped");
            }
            return b;
        }

        private void Init(byte[] p, int nhl, int thl)
        {
            Bytes = p;
            Nhl = nhl;
            Thl = thl;
            EP1 = W.AddressEP(1, false);
            EP2 = W.AddressEP(2, false);
            R2 = W.Routes["false2"];
        }

        /// <summary>The packet bytes and header lengths of each run.</summary>
        public byte[] Bytes = [];
        public int Nhl;
        public int Thl;

        /// <summary>Restores a used packet to the template bytes and a fresh state, for allocation tests.</summary>
        public void Restore(PacketBuffer pkt)
        {
            Span<byte> n = pkt.NetworkHeader().Slice();
            Span<byte> t = pkt.TransportHeader().Slice();
            Bytes.AsSpan(0, Nhl).CopyTo(n);
            Bytes.AsSpan(Nhl, Thl).CopyTo(t);
            if (pkt.Data().PullUp(Bytes.Length - Nhl - Thl, out Span<byte> d))
            {
                Bytes.AsSpan(Nhl + Thl).CopyTo(d);
            }
            pkt.Tuple = null;
            pkt.DnatDone = false;
            pkt.SnatDone = false;
        }

        /// <summary>Runs a new packet through Prerouting and Input.</summary>
        public bool RunIn()
        {
            PacketBuffer pkt = MakePacket(Bytes, false, Nhl, Thl);
            bool ok = RunInOn(pkt);
            pkt.DecRef();
            return ok;
        }

        /// <summary>Runs pkt through Prerouting and Input.</summary>
        public bool RunInOn(PacketBuffer pkt)
        {
            IPTables it = W.S.IPTables();
            return it.CheckPrerouting(pkt, EP1, "eth0") && it.CheckInput(pkt, "eth0");
        }

        /// <summary>Runs a new packet through Prerouting, Forward, and Postrouting.</summary>
        public bool RunFwd()
        {
            PacketBuffer pkt = MakePacket(Bytes, false, Nhl, Thl);
            bool ok = RunFwdOn(pkt);
            pkt.DecRef();
            return ok;
        }

        /// <summary>Runs pkt through Prerouting, Forward, and Postrouting.</summary>
        public bool RunFwdOn(PacketBuffer pkt)
        {
            IPTables it = W.S.IPTables();
            return it.CheckPrerouting(pkt, EP1, "eth0") && it.CheckForward(pkt, "eth0", "eth1") && it.CheckPostrouting(pkt, R2, EP2, "eth1");
        }
    }
}
