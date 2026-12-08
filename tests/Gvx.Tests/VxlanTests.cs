// Differential tests for pkg/tcpip/link/vxlan. They replay
// tests/golden/fdlink/vxlan.txt from oracle/golden_fdlvxlan.go: VXLAN links
// over a netstack with IPv4 and UDP on a channel underlay.

using Gvx.Errors;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Link.Vxlan;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Stack;
using static Gvx.Tests.TcpipGolden;
using ChannelEP = Gvx.Tcpip.Link.Channel.Endpoint;
using ChannelLink = Gvx.Tcpip.Link.Channel.Channel;
using H = Gvx.Tcpip.Header.Header;
using StackT = Gvx.Tcpip.Stack.Stack;
using TcpipRoute = Gvx.Tcpip.Route;
using Udp = Gvx.Tcpip.Transport.Udp.Udp;
using VxEndpoint = Gvx.Tcpip.Link.Vxlan.Endpoint;

namespace Gvx.Tests;

/// <summary>Records deliveries and counts sentinel frames (fdlVxRec).</summary>
internal sealed class FdlVxRec : INetworkDispatcher
{
    private static readonly byte[] s_sentinel = [0x5e, 0x17, 0x5e, 0x17, 0x5e, 0x17];
    private readonly List<string> _out = [];
    private int _sentinels;

    public void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        byte[] data = pkt.Data().AsRange().ToSlice() ?? [];
        lock (_out)
        {
            if (data.AsSpan().SequenceEqual(s_sentinel))
            {
                _sentinels++;
                Monitor.PulseAll(_out);
                return;
            }
            _out.Add($"N{(uint)protocol}/{Lnk.Pkt(pkt)}");
        }
    }

    public void DeliverLinkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
    }

    public string Take(int n)
    {
        lock (_out)
        {
            DateTime deadline = DateTime.UtcNow.AddSeconds(20);
            while (_sentinels < n)
            {
                Assert.True(DateTime.UtcNow < deadline, "sentinel never arrived");
                Monitor.Wait(_out, 50);
            }
            string s = string.Join(",", _out);
            _out.Clear();
            return s == "" ? "-" : s;
        }
    }
}

public class VxlanTests
{
    private static string A(Address a) => a.Len() == 0 ? "-" : Hx(a.AsSlice());

    private static Address PA(string s) => s == "-" ? default : Address.AddrFromSlice(Unhex(s));

    private static string Err(GoError? e) => e is null ? "nil" : e.Message;

    private static string Props(VxEndpoint e)
    {
        Config c = e.Config();
        return $"{Lnk.Props(e)} | {c.VNI} {c.Port} {A(c.Local)} {A(c.Group)} {(int)c.Link} {c.TTL} {c.TOS} {c.DF} {B(c.Learning)} {c.AgeingSeconds} {c.Limit} {c.PortLow} {c.PortHigh} {B(c.UDPCsum)} {B(c.GBP)} {B(c.IPv6())} {c.MTU} {Hx(c.Address.AsSpan())}";
    }

    private static string Fdb(VxEndpoint e)
    {
        var out_ = new List<string>();
        foreach (FDBEntry f in e.FDB())
        {
            string rs = string.Join(";", f.Remotes.Select(r => $"{A(r.IP)}:{r.Port}:{r.VNI}:{(int)r.Link}"));
            out_.Add($"{Hx(f.MAC.AsSpan())}/{f.State}/{f.Flags}/{B(f.Static())}/{rs}");
        }
        return out_.Count == 0 ? "-" : string.Join(",", out_);
    }

    [Fact]
    public void VxlanGolden()
    {
        string[] lines = File.ReadAllLines(Golden.PathOf("fdlink", "vxlan.txt"));
        StackT? s = null;
        ChannelEP? under = null;
        var eps = new List<VxEndpoint>();
        var recs = new List<FdlVxRec>();
        var sentinels = new List<int>();
        int scenarios = 0;
        int lineNo = 0;
        foreach (string want in lines)
        {
            lineNo++;
            int arrow = want.IndexOf(" => ", StringComparison.Ordinal);
            string[] f = want[..arrow].Split(' ');
            string line;
            if (f[0] == "vx")
            {
                Finish(s, eps);
                eps.Clear();
                recs.Clear();
                sentinels.Clear();
                ulong sc = ulong.Parse(f[1]);
                s = StackT.New(new Gvx.Tcpip.Stack.Options
                {
                    NetworkProtocols = [Ipv4.NewProtocol],
                    TransportProtocols = [Udp.NewProtocol],
                    Clock = ManualClock.NewManualClock(),
                    RandSource = new SplitMixSource(sc),
                    SecureRNG = new IpTestReader(sc + 1000),
                });
                under = ChannelLink.New(256, uint.Parse(f[2]), default);
                Assert.Null(s.CreateNIC((NICID)1, under));
                Assert.Null(s.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = H.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom4(10, 0, 0, 1), 24) }, default));
                s.SetRouteTable([new TcpipRoute { Destination = new AddressWithPrefix(Address.AddrFrom4(10, 0, 0, 0), 24).Subnet(), NIC = (NICID)1 }]);
                scenarios++;
                continue;
            }
            switch (f[0])
            {
                case "new":
                {
                    string[] o = f[7].Split('.');
                    var cfg = new Config
                    {
                        ID = (NICID)(10 + lineNo),
                        VNI = uint.Parse(f[1]),
                        Port = ushort.Parse(f[2]),
                        Local = PA(f[3]),
                        Group = PA(f[4]),
                        Link = (NICID)int.Parse(f[5]),
                        MTU = uint.Parse(f[6]),
                        TTL = byte.Parse(o[0]),
                        TOS = byte.Parse(o[1]),
                        DF = byte.Parse(o[2]),
                        Learning = o[3] == "true",
                        AgeingSeconds = 300,
                        Limit = uint.Parse(o[4]),
                        UDPCsum = o[5] == "true",
                        GBP = o[6] == "true",
                        Address = Lnk.LA(o[7]),
                        PortLow = ushort.Parse(o[8]),
                        PortHigh = ushort.Parse(o[9]),
                    };
                    GoError? err = Vxlan.New(s!, cfg, out VxEndpoint? e);
                    line = $"{want[..arrow]} => {Err(err)}";
                    if (err is null)
                    {
                        var rec = new FdlVxRec();
                        e!.Attach(rec);
                        eps.Add(e);
                        recs.Add(rec);
                        sentinels.Add(0);
                        line += " " + Props(e);
                    }
                    break;
                }
                case "fdbadd":
                {
                    string[] m = f[9].Split('.');
                    var mode = new UpdateMode { Create = m[0] == "true", Excl = m[1] == "true", Replace = m[2] == "true", Append = m[3] == "true" };
                    var r = new Remote { IP = PA(f[5]), Port = ushort.Parse(f[6]), VNI = uint.Parse(f[7]), Link = (NICID)int.Parse(f[8]) };
                    GoError? err = eps[int.Parse(f[1])].FDBUpdate(Lnk.LA(f[2]), ushort.Parse(f[3]), byte.Parse(f[4]), r, mode);
                    line = $"{want[..arrow]} => {Err(err)}";
                    break;
                }
                case "fdbdel":
                {
                    var r = new Remote { IP = PA(f[3]), Port = ushort.Parse(f[4]), VNI = uint.Parse(f[5]) };
                    line = $"{want[..arrow]} => {Err(eps[int.Parse(f[1])].FDBDelete(Lnk.LA(f[2]), r))}";
                    break;
                }
                case "fdb":
                    line = $"fdb {f[1]} => {Fdb(eps[int.Parse(f[1])])}";
                    break;
                case "tx":
                {
                    PacketBuffer p = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(Unhex(f[2])) });
                    PacketBufferList l = default;
                    l.PushBack(p);
                    Error? err = eps[int.Parse(f[1])].WritePackets(l, out long n);
                    p.DecRef();
                    var outs = new List<string>();
                    for (PacketBuffer? q = under!.Read(); q is not null; q = under.Read())
                    {
                        View v = q.ToView();
                        outs.Add(Hx(v.AsSlice()));
                        v.Release();
                        q.DecRef();
                    }
                    line = $"tx {f[1]} {f[2]} => {n} {Lnk.Err(err)} {(outs.Count == 0 ? "-" : string.Join(",", outs))}";
                    break;
                }
                case "rx":
                {
                    int i = int.Parse(f[1]);
                    foreach (string d in f[2].Split(','))
                    {
                        under!.InjectInbound(H.IPv4ProtocolNumber, PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(Unhex(d)) }));
                    }
                    sentinels[i]++;
                    line = $"rx {f[1]} {f[2]} => {recs[i].Take(sentinels[i])}";
                    break;
                }
                case "close":
                {
                    int i = int.Parse(f[1]);
                    eps[i].Close();
                    eps.RemoveAt(i);
                    recs.RemoveAt(i);
                    sentinels.RemoveAt(i);
                    line = $"close {f[1]} => -";
                    break;
                }
                default:
                    throw new InvalidDataException(want);
            }
            Assert.True(want == line, $"line {lineNo}: want {want} got {line}");
        }
        Finish(s, eps);
        Assert.Equal(30, scenarios);
    }

    private static void Finish(StackT? s, List<VxEndpoint> eps)
    {
        if (s is null)
        {
            return;
        }
        foreach (VxEndpoint e in eps)
        {
            e.Close();
        }
        Vxlan.CloseStack(s);
        s.Close();
    }

    [Fact]
    public void FdbAgeing()
    {
        Func<long> old = Vxlan.Now;
        long now = 1_000_000_000_000;
        Vxlan.Now = () => now;
        try
        {
            StackT s = StackT.New(new Gvx.Tcpip.Stack.Options { NetworkProtocols = [Ipv4.NewProtocol], TransportProtocols = [Udp.NewProtocol] });
            Assert.Null(Vxlan.New(s, new Config { ID = (NICID)5, VNI = 9, AgeingSeconds = 2, Learning = true, Address = Lnk.MACs[0] }, out VxEndpoint? e));
            var mac = new LinkAddress([2, 0, 0, 0, 0, 0x33]);
            Assert.Null(e!.FDBUpdate(mac, Vxlan.NUDReachable, 0, new Remote { IP = Address.AddrFrom4(10, 0, 0, 7), Port = 8472, VNI = 9 }, new UpdateMode { Create = true }));
            Assert.Single(e.FDB());
            now += 1_999_999_999;
            Assert.Single(e.FDB());
            now += 1;
            Assert.Empty(e.FDB());
            e.Close();
            Vxlan.CloseStack(s);
            s.Close();
        }
        finally
        {
            Vxlan.Now = old;
        }
    }
}
