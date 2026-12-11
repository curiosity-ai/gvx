// Differential tests for the pkg/tcpip/link/sharedmem endpoints. They replay
// tests/golden/fdlink/sharedmem.txt from oracle/golden_fdlshm.go: a client
// and a server endpoint over a real queue pair, with packets both ways.

using Gvx.Tcpip;
using Gvx.Tcpip.Link.Sharedmem;
using Gvx.Tcpip.Stack;
using static Gvx.Tests.TcpipGolden;
using ShmOptions = Gvx.Tcpip.Link.Sharedmem.Options;

namespace Gvx.Tests;

/// <summary>Records deliveries and counts sentinels (fdlShmRec).</summary>
internal sealed class FdlShmRec(byte[] sentinel) : INetworkDispatcher
{
    private readonly List<string> _out = [];
    private int _sentinels;

    public void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        byte[] data = pkt.Data().AsRange().ToSlice() ?? [];
        lock (_out)
        {
            _out.Add($"N{(uint)protocol}/{Lnk.Pkt(pkt)}");
            if (data.AsSpan().IndexOf(sentinel) >= 0)
            {
                _sentinels++;
                Monitor.PulseAll(_out);
            }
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

public class SharedmemTests
{
    private static string ShmDir() => Directory.Exists(Sharedmem.DefaultTmpDir) ? "" : Path.GetTempPath();

    private static List<PacketBuffer> Pkts(string specs, ILinkEndpoint sender)
    {
        var pkts = new List<PacketBuffer>();
        foreach (string s in specs.Split(','))
        {
            string[] f = s.Split('.');
            PacketBuffer p = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = 64, Payload = Gvx.Buffer.MakeWithData(Unhex(f[1])) });
            p.NetworkProtocolNumber = (NetworkProtocolNumber)uint.Parse(f[0]);
            p.EgressRoute.LocalLinkAddress = Lnk.MACs[0];
            p.EgressRoute.RemoteLinkAddress = Lnk.MACs[1];
            sender.AddHeader(p);
            pkts.Add(p);
        }
        return pkts;
    }

    [Fact]
    public void SharedmemGolden()
    {
        Assert.SkipUnless(Gvx.Tcpip.Link.Fdbased.Fdbased.Supported, "shared memory queues need Linux eventfds");
        string[] lines = File.ReadAllLines(Golden.PathOf("fdlink", "sharedmem.txt"));
        int i = 0;
        int scenarios = 0;
        while (i < lines.Length)
        {
            string head = lines[i++];
            string[] f = head[..head.IndexOf(" => ", StringComparison.Ordinal)].Split(' ');
            Assert.Equal("shm", f[0]);
            uint bufSize = uint.Parse(f[1]);
            LinkAddress caddr = Lnk.LA(f[2]);
            LinkAddress saddr = Lnk.LA(f[3]);
            bool virtio = f[4] == "true";
            bool csum = f[5] == "true";
            QueuePair qp = QueuePair.NewQueuePair(ShmDir());
            ILinkEndpoint client = Sharedmem.New(new ShmOptions
            {
                MTU = 1500, BufferSize = bufSize, LinkAddress = caddr, TX = qp.TXQueueConfig(), RX = qp.RXQueueConfig(),
                PeerFD = -1, TXChecksumOffload = csum, RXChecksumOffload = csum, VirtioNetHeaderRequired = virtio, GSOMaxSize = 32768,
            });
            ILinkEndpoint server = Sharedmem.NewServerEndpoint(new ShmOptions
            {
                MTU = 1400, BufferSize = bufSize, LinkAddress = saddr, TX = qp.TXQueueConfig(), RX = qp.RXQueueConfig(),
                PeerFD = -1, TXChecksumOffload = csum,
            });
            Assert.Equal(head, $"{head[..head.IndexOf(" => ", StringComparison.Ordinal)]} => {Lnk.Props(client)} | {Lnk.Props(server)}");

            byte[] sentinel = [];
            FdlShmRec? crec = null;
            FdlShmRec? srec = null;
            int cs = 0;
            int ss = 0;
            while (i < lines.Length && !lines[i].StartsWith("shm ", StringComparison.Ordinal))
            {
                string want = lines[i++];
                string spec = want[4..want.IndexOf(" => ", StringComparison.Ordinal)];
                if (crec is null)
                {
                    // The sentinel's UDP header and payload end every batch.
                    byte[] last = Unhex(spec[(spec.LastIndexOf('.') + 1)..]);
                    sentinel = last[20..];
                    crec = new FdlShmRec(sentinel);
                    srec = new FdlShmRec(sentinel);
                    client.Attach(crec);
                    server.Attach(srec);
                }
                if (want.StartsWith("c2s ", StringComparison.Ordinal))
                {
                    string res = Lnk.Write(client, Pkts(spec, client));
                    ss++;
                    Assert.Equal(want, $"c2s {spec} => {res} | {srec!.Take(ss)}");
                    continue;
                }
                List<PacketBuffer> pkts = Pkts(spec, server);
                while (pkts.Count > 0)
                {
                    PacketBufferList l = default;
                    foreach (PacketBuffer p in pkts)
                    {
                        l.PushBack(p);
                    }
                    Error? err = server.WritePackets(l, out long sent);
                    for (int k = 0; k < sent; k++)
                    {
                        pkts[k].DecRef();
                    }
                    pkts.RemoveRange(0, (int)sent);
                    if (err is not null)
                    {
                        Thread.Sleep(1);
                    }
                }
                cs++;
                Assert.Equal(want, $"s2c {spec} => {crec!.Take(cs)}");
            }

            // Stop the server: its loop ends after one more packet.
            server.Close();
            var lastPkts = Pkts($"2048.{Hx(SentinelFrame(sentinel))}", client);
            Lnk.Write(client, lastPkts);
            server.Wait();
            client.Close();
            client.Wait();
            qp.Close();
            scenarios++;
        }
        Assert.Equal(24, scenarios);
    }

    // The sentinel IPv4 packet is a fixed 20-byte header plus the UDP part; any packet ends the
    // server loop, so the header bytes need not match Go's.
    private static byte[] SentinelFrame(byte[] udp) => [.. new byte[20], .. udp];
}
