// Replays oracle/kernelgolden/netfilter_golden_test.go (tests/golden/netfilter):
// iptables socket options on netstack sockets of a kernel whose stack starts
// with Netfilter.DefaultLinuxTables, packets run through the hooks, and
// traffic through the channel NIC.

using System.Buffers.Binary;
using System.Globalization;
using Gvx.Abi;
using Gvx.Marshalling;
using Gvx.Sentry.Socket.Netfilter;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Tests;

[Collection(KernelFixtureCollection.Name)]
public sealed class NetfilterGoldenTests
{
    private static bool Supported() =>
        OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
        System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096;

    private sealed class Fixture
    {
        public readonly SockTestFixture F = new();
        public readonly List<string> Logs = [];

        public void Init()
        {
            F.Init(Netfilter.DefaultLinuxTables);
            Netfilter.SetStackLog(F.S, (level, line) => Logs.Add($"{level} {line}"));
        }

        private static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

        public void Op(string line)
        {
            var fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            long N(int i) => fs[i].StartsWith("0x", StringComparison.Ordinal)
                ? long.Parse(fs[i].AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture)
                : long.Parse(fs[i], CultureInfo.InvariantCulture);
            string output;
            switch (fs[0])
            {
                case "iptdump":
                case "getoptin":
                {
                    string res = "";
                    F.K.Run(1, t => res = GetOpt(t, fs, N));
                    output = res;
                    break;
                }
                case "check":
                    output = Check(fs, N);
                    break;
                case "inject":
                {
                    byte[] b = Convert.FromHexString(fs[2]);
                    PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(b) });
                    F.Ch.InjectInbound(N(1) != 0 ? H.IPv6ProtocolNumber : H.IPv4ProtocolNumber, pkt);
                    pkt.DecRef();
                    output = "ok";
                    break;
                }
                case "drain":
                {
                    var res = new List<string>();
                    while (F.Ch.Read() is { } pkt)
                    {
                        if (pkt.NetworkProtocolNumber == H.IPv4ProtocolNumber)
                        {
                            byte[] b = pkt.ToView().AsSlice().ToArray();
                            if (b.Length >= 20 && b[0] >> 4 == 4)
                            {
                                b[4] = b[5] = b[10] = b[11] = 0;
                            }
                            res.Add(Hex(b));
                        }
                        pkt.DecRef();
                    }
                    output = res.Count.ToString(CultureInfo.InvariantCulture);
                    if (res.Count > 0)
                    {
                        output += " " + string.Join(' ', res);
                    }
                    break;
                }
                case "logs":
                    output = Logs.Count.ToString(CultureInfo.InvariantCulture);
                    foreach (string l in Logs)
                    {
                        output += " | " + l;
                    }
                    Logs.Clear();
                    break;
                default:
                    F.Op(line);
                    return;
            }
            F.Out.Add("> " + line);
            F.Out.Add("= " + output);
        }

        private string GetOpt(KTask t, string[] fs, Func<int, long> n)
        {
            var (file, s) = SockTestFixture.Sock(t, (int)n(1));
            try
            {
                if (fs[0] == "getoptin")
                {
                    t.CopyOutBytes(F.Scratch, Convert.FromHexString(fs[5]), out _);
                    var err = s!.GetSockOpt(t, n(2), n(3), F.Scratch, n(4), out var v);
                    return err is not null ? SockTestFixture.Err(err) : Marshal(v!);
                }
                long level = n(2) != 0 ? Linux.SOL_IPV6 : Linux.SOL_IP;
                var name = new byte[Linux.XT_TABLE_MAXNAMELEN];
                if (fs[3] != "-")
                {
                    for (int i = 0; i < fs[3].Length; i++)
                    {
                        name[i] = (byte)fs[3][i];
                    }
                }
                t.CopyOutBytes(F.Scratch, name, out _);
                var ierr = s!.GetSockOpt(t, level, Linux.IPT_SO_GET_INFO, F.Scratch, Linux.SizeOfIPTGetinfo, out var iv);
                if (ierr is not null)
                {
                    return "info " + SockTestFixture.Err(ierr);
                }
                byte[] info = MarshalBytes(iv!);
                uint size = BinaryPrimitives.ReadUInt32LittleEndian(info.AsSpan(80));
                var req = new byte[Linux.SizeOfIPTGetEntries];
                name.CopyTo(req, 0);
                BinaryPrimitives.WriteUInt32LittleEndian(req.AsSpan(32), size);
                t.CopyOutBytes(F.Scratch, req, out _);
                var eerr = s.GetSockOpt(t, level, Linux.IPT_SO_GET_ENTRIES, F.Scratch, Linux.SizeOfIPTGetEntries + size, out var ev);
                if (eerr is not null)
                {
                    return "info " + Hex(info) + " entries " + SockTestFixture.Err(eerr);
                }
                return "info " + Hex(info) + " entries " + Marshal(ev!);
            }
            finally
            {
                file?.DecRef(t);
            }
        }

        private static byte[] MarshalBytes(IMarshallable v)
        {
            var b = new byte[v.SizeBytes()];
            v.MarshalBytes(b);
            return b;
        }

        private static string Marshal(IMarshallable v) => Hex(MarshalBytes(v));

        private string Check(string[] fs, Func<int, long> n)
        {
            byte[] b = Convert.FromHexString(fs[7]);
            bool v6 = n(2) != 0;
            PacketBuffer pkt = IptTest.MakePacket(b, v6, (int)n(3), (int)n(4));
            string inName = fs[5] == "-" ? "" : fs[5];
            string outName = fs[6] == "-" ? "" : fs[6];
            IPTables it = F.S.IPTables();
            var res = new List<string>();
            bool ok = true;
            void Step(string name, Func<bool> f)
            {
                if (!ok)
                {
                    return;
                }
                ok = f();
                res.Add($"{name}:{(ok ? "true" : "false")}:m={pkt.Mark}:cm={pkt.ConnMark()}");
            }
            switch (fs[1])
            {
                case "in":
                    Step("pre", () => it.CheckPrerouting(pkt, null, inName));
                    Step("input", () => it.CheckInput(pkt, inName));
                    break;
                case "fwd":
                    Step("pre", () => it.CheckPrerouting(pkt, null, inName));
                    Step("fwd", () => it.CheckForward(pkt, inName, outName));
                    Step("post", () => it.CheckPostrouting(pkt, null, null, outName));
                    break;
                case "out":
                    Step("out", () => it.CheckOutput(pkt, null, outName));
                    Step("post", () => it.CheckPostrouting(pkt, null, null, outName));
                    break;
                default:
                    throw new InvalidOperationException("bad path " + fs[1]);
            }
            pkt.DecRef();
            return string.Join(' ', res);
        }
    }

    [Fact]
    public void NetfilterMatchesGo()
    {
        if (!Supported())
        {
            return;
        }
        string[] golden = Golden.Lines("netfilter", "netfilter.txt");
        Assert.True(golden.Length > 100);
        var f = new Fixture();
        f.Init();
        try
        {
            var outLines = f.F.Out;
            int i = 0;
            while (i < golden.Length)
            {
                string line = golden[i];
                Assert.StartsWith("> ", line);
                int start = outLines.Count;
                f.Op(line[2..]);
                for (int j = start; j < outLines.Count; j++, i++)
                {
                    Assert.True(i < golden.Length, $"extra output: {outLines[j]}");
                    Assert.Equal(golden[i], outLines[j]);
                }
            }
        }
        finally
        {
            Netfilter.SetStackLog(f.F.S, null);
        }
    }
}

[Collection(KernelFixtureCollection.Name)]
public sealed class NfnetlinkGoldenTests
{
    /// <summary>Replays tests/golden/netfilter/nfnetlink.txt: NETLINK_NETFILTER requests and replies.</summary>
    [Fact]
    public void NfnetlinkMatchesGo()
    {
        if (!(OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
            System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096))
        {
            return;
        }
        string[] golden = Golden.Lines("netfilter", "nfnetlink.txt");
        Assert.True(golden.Length > 50);
        Gvx.Tcpip.Nftables.Nft.EnableNFTables();
        var f = new SockTestFixture();
        f.Init(Netfilter.DefaultLinuxTables, s =>
        {
            s.SetNFTables(Gvx.Tcpip.Nftables.NFTables.NewNFTables(s, s.Clock(), new Gvx.Rand.RNG(new NftRandStream(1))));
            IPTables it = s.IPTables();
            it.ForceReplaceTable(TableID.FilterID, it.GetTable(TableID.FilterID, false), false);
        });
        int i = 0;
        while (i < golden.Length)
        {
            string line = golden[i];
            Assert.StartsWith("> ", line);
            int start = f.Out.Count;
            f.Op(line[2..]);
            for (int j = start; j < f.Out.Count; j++, i++)
            {
                Assert.True(i < golden.Length, $"extra output: {f.Out[j]}");
                Assert.Equal(golden[i], f.Out[j]);
            }
        }
    }
}

public sealed class NetfilterAllocTests
{
    /// <summary>
    /// A UDP packet through a filter table from IPT_SO_SET_REPLACE (a user
    /// chain, multiport, udp, tcp, icmp, comment, and LOG rules) allocates
    /// nothing in the rule engine. Go allocates only the packet
    /// (BenchmarkNetfilterChain).
    /// </summary>
    [Fact]
    public void ChainAllocatesNothing()
    {
        byte[] blob = IptTest.NetfilterFilterBlob(Golden.Lines("netfilter", "netfilter.txt"));
        var b = IptTest.BenchSetup.Udp7050(s =>
            Assert.Null(Netfilter.SetEntries(new UserNamespaceMapper(Gvx.Sentry.Kernel.Auth.UserNamespace.NewRootUserNamespace()), s, blob, false)));
        PacketBuffer pkt = IptTest.MakePacket(b.Bytes, false, b.Nhl, b.Thl);
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                b.Restore(pkt);
                if (!b.RunInOn(pkt))
                {
                    throw new InvalidOperationException("dropped");
                }
            }
        });
        pkt.DecRef();
        b.W.Destroy();
        Assert.Equal(0, bytes);
    }
}
