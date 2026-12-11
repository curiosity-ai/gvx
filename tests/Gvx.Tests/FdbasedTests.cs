// Differential tests for pkg/tcpip/link/fdbased. They replay
// tests/golden/fdlink/fdbased.txt from oracle/golden_fdlbased.go over real
// socketpairs and pipes, so they run on Linux only.

using Gvx.Interop;
using Gvx.Tcpip;
using Gvx.Tcpip.Link.Fdbased;
using Gvx.Tcpip.Stack;
using static Gvx.Tests.TcpipGolden;
using FdEndpoint = Gvx.Tcpip.Link.Fdbased.Endpoint;
using Options = Gvx.Tcpip.Link.Fdbased.Options;

namespace Gvx.Tests;

/// <summary>Records deliveries and signals when the sentinel frame arrives.</summary>
internal sealed class FdlRec : INetworkDispatcher
{
    public readonly List<string> Out = [];
    public readonly ManualResetEventSlim Done = new();

    public void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        byte[] data = pkt.Data().AsRange().ToSlice() ?? [];
        lock (Out)
        {
            Out.Add($"N{(uint)protocol}/{Lnk.Pkt(pkt)}/{pkt.GROSegmentSize}/{B(pkt.RXChecksumValidated)}");
        }
        if (data.Length >= 4 && data.AsSpan(data.Length - 4).SequenceEqual(new byte[] { 0xfd, 0x1d, 0xfd, 0x1d }))
        {
            Done.Set();
        }
    }

    public void DeliverLinkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        lock (Out)
        {
            Out.Add($"L{(uint)protocol}/{Lnk.Pkt(pkt)}");
        }
    }
}

public class FdbasedTests
{
    private const int AfUnix = 1;
    private const int SockSeqpacket = 5;
    private const int ONonblock = 0x800;

    internal static (int, int) SocketPair()
    {
        Assert.Equal(0, Posix.Socketpair(AfUnix, SockSeqpacket, 0, out int a, out int b));
        return (a, b);
    }

    internal static void SetNonblock(int fd)
    {
        int fl = Posix.Fcntl(fd, 3, 0);
        Posix.Fcntl(fd, 4, fl | ONonblock);
    }

    internal static string ReadPeer(int fd, bool stream)
    {
        var out_ = new List<string>();
        byte[] buf = new byte[70000];
        var all = new List<byte>();
        while (true)
        {
            long n = Posix.Read(fd, buf);
            if (n <= 0)
            {
                break;
            }
            if (stream)
            {
                all.AddRange(buf.AsSpan(0, (int)n));
            }
            else
            {
                out_.Add(Hx(buf.AsSpan(0, (int)n)));
            }
        }
        if (stream)
        {
            return Hx(all.ToArray());
        }
        return out_.Count == 0 ? "-" : string.Join(",", out_);
    }

    private static string Try(Func<object> f)
    {
        try
        {
            f();
            return "<nil>";
        }
        catch (Exception e) when (e is IOException or InvalidOperationException)
        {
            return e.Message;
        }
    }

    private static PacketBuffer BuildPkt(string spec, FdEndpoint ep)
    {
        string[] f = spec.Split('.');
        PacketBuffer p = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = 64, Payload = Gvx.Buffer.MakeWithData(Unhex(f[8])) });
        p.NetworkProtocolNumber = (NetworkProtocolNumber)uint.Parse(f[1]);
        p.EgressRoute.LocalLinkAddress = Lnk.MACs[0];
        p.EgressRoute.RemoteLinkAddress = Lnk.LA(f[9]);
        byte[] nethdr = Unhex(f[7]);
        if (nethdr.Length > 0)
        {
            nethdr.CopyTo(p.NetworkHeader().Push(nethdr.Length));
        }
        p.Hash = uint.Parse(f[0]);
        p.GSOOptions = new GSO
        {
            Type = (GSOType)long.Parse(f[2]),
            NeedsCsum = f[3] == "true",
            CsumOffset = ushort.Parse(f[4]),
            MSS = ushort.Parse(f[5]),
            L3HdrLen = ushort.Parse(f[6]),
        };
        ep.AddHeader(p);
        return p;
    }

    [Fact]
    public void FdbasedGolden()
    {
        Assert.SkipUnless(Fdbased.Supported, "fdbased builds on Linux only");
        string[] lines = File.ReadAllLines(Golden.PathOf("fdlink", "fdbased.txt"));
        int i = 0;
        int scenarios = 0;
        while (i < lines.Length)
        {
            string want = lines[i++];
            int arrow = want.IndexOf(" => ", StringComparison.Ordinal);
            string[] f = want[..arrow].Split(' ');
            switch (f[0])
            {
                case "new":
                    Assert.Equal(want, $"new {f[1]} => {NewError(f[1])}");
                    break;
                case "ep":
                    i = Scenario(lines, i - 1);
                    scenarios++;
                    break;
                case "wclosed":
                    Assert.Equal(want, $"wclosed {f[1]} => {WriteClosed(int.Parse(f[1]))}");
                    break;
                case "inj":
                    Assert.Equal(want, Inject(f[1]));
                    break;
                default:
                    throw new InvalidDataException(want);
            }
        }
        Assert.Equal(64, scenarios);
    }

    private static string NewError(string name)
    {
        (int a, int b) = SocketPair();
        try
        {
            return name switch
            {
                "empty" => Try(() => Fdbased.New(new Options { MTU = 1500 })),
                "neghdr" => Try(() => Fdbased.New(new Options { FDs = [a], MaxSyscallHeaderBytes = -1 })),
                "badfd" => Try(() => Fdbased.New(new Options { FDs = [-1] })),
                "preconf" => Try(() => Fdbased.New(new Options { FDs = [a], PreConfigured = true, ProcessorsPerChannel = 1 })),
                "badmode" => Try(() => Fdbased.New(new Options { FDs = [a], PacketDispatchMode = (PacketDispatchMode)7, ProcessorsPerChannel = 1 })),
                _ => throw new InvalidDataException(name),
            };
        }
        finally
        {
            Posix.Close(a);
            Posix.Close(b);
        }
    }

    private static string WriteClosed(int k)
    {
        int fd;
        if (k == 0)
        {
            (int a, int b) = SocketPair();
            Posix.Close(b);
            fd = a;
        }
        else
        {
            Assert.Equal(0, Posix.Pipe2(0, out int r, out int w));
            Posix.Close(r);
            fd = w;
        }
        ILinkEndpoint ep = Fdbased.New(new Options { FDs = [fd], MTU = 1500, ProcessorsPerChannel = 1 });
        string res = Lnk.Write(ep, [Lnk.NewPkt(Gvx.Tcpip.Header.Header.IPv4ProtocolNumber, [1, 2, 3], default, default, default),
            Lnk.NewPkt(Gvx.Tcpip.Header.Header.IPv4ProtocolNumber, [4, 5], default, default, default)]);
        ep.Close();
        Posix.Close(fd);
        return res;
    }

    private static string Inject(string frameHex)
    {
        (int a, int b) = SocketPair();
        try
        {
            SetNonblock(b);
            InjectableEndpoint e = Fdbased.NewInjectable(a, 1500, LinkEndpointCapabilities.CapabilityResolutionRequired);
            var rec = new FdlRec();
            e.Attach(rec);
            byte[] frame = Unhex(frameHex);
            e.InjectInbound(Gvx.Tcpip.Header.Header.IPv4ProtocolNumber, Lnk.Inbound(frame));
            Error? werr = e.InjectOutbound(default, View.NewWithData(frame));
            return $"inj {frameHex} => {Lnk.Props(e)} {string.Join(",", rec.Out)} {B(e.IsAttached())} {Lnk.Err(werr)} | {ReadPeer(b, false)}";
        }
        finally
        {
            Posix.Close(a);
            Posix.Close(b);
        }
    }

    private static int Scenario(string[] lines, int i)
    {
        string head = lines[i++];
        string[] f = head[..head.IndexOf(" => ", StringComparison.Ordinal)].Split(' ');
        var mode = (PacketDispatchMode)long.Parse(f[1]);
        bool eth = f[2] == "true";
        int gso = int.Parse(f[3]);
        bool gro = f[4] == "true";
        bool rxcsum = f[5] == "true";
        int nfds = int.Parse(f[6]);
        bool withPipe = f[7] == "true";
        long maxhdr = long.Parse(f[8]);
        uint mtu = uint.Parse(f[9]);
        LinkAddress addr = Lnk.LA(f[10]);

        var epFDs = new List<int>();
        var peers = new List<int>();
        var stream = new List<bool>();
        for (int k = 0; k < nfds; k++)
        {
            (int a, int b) = SocketPair();
            SetNonblock(b);
            epFDs.Add(a);
            peers.Add(b);
            stream.Add(false);
        }
        if (withPipe)
        {
            Assert.Equal(0, Posix.Pipe2(ONonblock, out int r, out int w));
            epFDs.Add(w);
            peers.Add(r);
            stream.Add(true);
        }

        var closed = new List<string>();
        var opts = new Options
        {
            FDs = [.. epFDs],
            MTU = mtu,
            EthernetHeader = eth,
            Address = addr,
            GSOMaxSize = new uint[] { 0, 65536, 32768 }[gso],
            GVisorGSOEnabled = gso == 2,
            PacketDispatchMode = mode,
            TXChecksumOffload = rxcsum,
            RXChecksumOffload = rxcsum,
            MaxSyscallHeaderBytes = maxhdr,
            GRO = gro,
            ProcessorsPerChannel = 1,
            ClosedFunc = err =>
            {
                lock (closed)
                {
                    closed.Add(Lnk.Err(err));
                }
            },
        };
        var ep = (FdEndpoint)Fdbased.New(opts);
        try
        {
            Assert.Equal(head, $"{head[..head.IndexOf(" => ", StringComparison.Ordinal)]} => {Lnk.Props(ep)}");

            while (lines[i].StartsWith("w ", StringComparison.Ordinal))
            {
                string want = lines[i++];
                string spec = want[2..want.IndexOf(" => ", StringComparison.Ordinal)];
                var pkts = spec.Split(';').Select(s => BuildPkt(s, ep)).ToList();
                string res = Lnk.Write(ep, pkts);
                var outs = new List<string>();
                for (int k = 0; k < peers.Count; k++)
                {
                    outs.Add(ReadPeer(peers[k], stream[k]));
                }
                Assert.Equal(want, $"w {spec} => {res} | {string.Join(" | ", outs)}");
            }

            string rline = lines[i++];
            string[] rf = rline[..rline.IndexOf(" => ", StringComparison.Ordinal)].Split(' ');
            foreach (string fr in rf[1].Split(','))
            {
                Assert.True(Posix.Write(peers[0], Unhex(fr)) >= 0);
            }
            Assert.True(Posix.Write(peers[0], Unhex(rf[2])) >= 0);
            var rec = new FdlRec();
            ep.Attach(rec);
            Assert.True(rec.Done.Wait(TimeSpan.FromSeconds(20)), "sentinel never arrived");
            bool attached = ep.IsAttached();
            ep.Attach(null);
            closed.Sort(StringComparer.Ordinal);
            Assert.Equal(rline, $"r {rf[1]} {rf[2]} => {B(attached)} {string.Join(",", rec.Out)} | {string.Join(",", closed)} | {B(ep.IsAttached())}");
        }
        finally
        {
            ep.Close();
            for (int k = 0; k < epFDs.Count; k++)
            {
                Posix.Close(epFDs[k]);
                Posix.Close(peers[k]);
            }
        }
        return i;
    }
}
