// Differential tests for pkg/tcpip/link/wgtun and GoNetip. They replay
// tests/golden/wgtun from oracle/golden_wgtun.go.

using Gvx.Tcpip;
using Gvx.Tcpip.Link.Wgtun;
using Gvx.Wireguard.Conn;
using Gvx.Wireguard.Tun;
using Gvx.Tcpip.Stack;
using ChannelLink = Gvx.Tcpip.Link.Channel.Channel;

namespace Gvx.Tests;

public class WgtunGoldenTests
{
    private static string Addr(GoNetip.Addr a) => $"{a} {(a.Is4 ? "true" : "false")} {(a.Is6 ? "true" : "false")} {(a.Is4In6 ? "true" : "false")}";

    [Fact]
    public void Endpoints()
    {
        string[] lines = Golden.Lines("wgtun", "endpoints.txt");
        int count = 0;
        for (int i = 0; i < lines.Length; i += 4)
        {
            string s = GoTokens.Unquote(lines[i]);
            string got;
            try
            {
                GoNetip.Addr a = GoNetip.ParseAddr(s);
                got = $"addr ok {Addr(a)} | {Addr(a.Unmap())}";
            }
            catch (GoNetipException e)
            {
                got = "addr err " + e.Message;
            }
            Assert.Equal(lines[i + 1], got);
            try
            {
                GoNetip.AddrPort ap = GoNetip.ParseAddrPort(s);
                got = $"addrport ok {ap} {ap.Port}";
            }
            catch (GoNetipException e)
            {
                got = "addrport err " + e.Message;
            }
            Assert.Equal(lines[i + 2], got);
            try
            {
                StdNetEndpoint ep = Wgtun.ParseEndpoint(s);
                got = $"endpoint ok {ep.DstToString()} {Addr(ep.DstIP())}";
            }
            catch (FormatException e)
            {
                got = "endpoint err " + e.Message;
            }
            Assert.Equal(lines[i + 3], got);
            count++;
        }
        Assert.True(count > 70);
    }

    [Fact]
    public void Proto()
    {
        foreach (string line in Golden.Lines("wgtun", "proto.txt"))
        {
            string[] f = line.Split(' ');
            byte first = Convert.ToByte(f[0], 16);
            byte[] p = new byte[int.Parse(f[1])];
            if (p.Length > 0)
            {
                p[0] = first;
            }
            Exception? err = Wgtun.IPPacketProtocol(p, out NetworkProtocolNumber proto);
            string got = err is null
                ? $"{f[0]} {f[1]} => {(uint)proto}"
                : $"{f[0]} {f[1]} => err {err.Message} {(err is InvalidIPPacketException ? "true" : "false")}";
            Assert.Equal(line, got);
        }
    }

    private sealed class Sink : INetworkDispatcher
    {
        public readonly List<string> Got = [];

        public void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
        {
            byte[] b = pkt.ToView().AsSlice().ToArray();
            Got.Add($"{(uint)protocol}.{b.Length}.{FdlPinned.Fnv(b)}");
        }

        public void DeliverLinkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
        {
        }
    }

    [Fact]
    public void DeviceGolden()
    {
        string[] lines = Golden.Lines("wgtun", "device.txt");
        byte seq = 0;
        void Fill(Span<byte> b)
        {
            for (int k = 0; k < b.Length; k++)
            {
                b[k] = ++seq;
            }
        }
        int i = 0;
        int runs = 0;
        while (i < lines.Length)
        {
            string[] head = lines[i++].Split(' ');
            Assert.Equal("run", head[0]);
            var ep = ChannelLink.New(Wgtun.DefaultQueueSize, 1420, default);
            var sink = new Sink();
            ep.Attach(sink);
            Device d = Wgtun.New(ep, $"wg{runs}");
            Assert.Equal(string.Join(' ', lines[i - 1]), $"run {d.Name()} {d.MTU()} {d.BatchSize()} {(d.File() is null ? "true" : "false")}");
            while (lines[i] != "end")
            {
                string want = lines[i++];
                string[] f = want.Split(' ');
                string got;
                switch (f[0])
                {
                    case "out":
                    {
                        PacketBufferList l = default;
                        foreach (string sz in f[1].Split(','))
                        {
                            byte[] b = new byte[int.Parse(sz)];
                            Fill(b);
                            l.PushBack(PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(b) }));
                        }
                        ep.WritePackets(l, out _);
                        l.Reset();
                        got = $"out {f[1]} => ok";
                        break;
                    }
                    case "read":
                    {
                        int nbufs = int.Parse(f[1]), nsizes = int.Parse(f[2]), bufsize = int.Parse(f[3]), offset = int.Parse(f[4]);
                        string prefix = $"read {f[1]} {f[2]} {f[3]} {f[4]} =>";
                        if (f[6] == "skip")
                        {
                            got = $"{prefix} skip";
                            break;
                        }
                        var bufs = new Memory<byte>[nbufs];
                        for (int k = 0; k < nbufs; k++)
                        {
                            bufs[k] = new byte[bufsize];
                        }
                        int[] sizes = new int[nsizes];
                        Exception? err = d.Read(bufs, sizes, offset, out int n);
                        if (err is not null)
                        {
                            got = $"{prefix} err {err.Message}";
                            break;
                        }
                        string ss = string.Join(',', sizes.Take(n));
                        string hs = string.Join(',', bufs.Take(n).Select(b => FdlPinned.Fnv(b.Span)));
                        got = $"{prefix} {n} {ss} {hs} | left {ep.NumQueued()}";
                        break;
                    }
                    case "write":
                    {
                        int offset = int.Parse(f[1]);
                        var bufs = new List<ReadOnlyMemory<byte>>();
                        if (f[2] != "-")
                        {
                            foreach (string spec in f[2].Split(','))
                            {
                                string[] p = spec.Split(':');
                                byte[] b = new byte[int.Parse(p[0])];
                                Fill(b);
                                if (p.Length > 1)
                                {
                                    b[offset] = Convert.ToByte(p[1], 16);
                                }
                                bufs.Add(b);
                            }
                        }
                        Exception? err = d.Write(bufs.ToArray(), offset, out int n);
                        string es = err is null ? "<nil>" : err.Message.Replace(' ', '_');
                        string dl = sink.Got.Count == 0 ? "-" : string.Join(',', sink.Got);
                        sink.Got.Clear();
                        got = $"write {f[1]} {f[2]} => {n} {es} | delivered {dl}";
                        break;
                    }
                    case "notify":
                        d.NotifyMTU();
                        got = "notify => ok";
                        break;
                    case "events":
                    {
                        int n = 0;
                        while (d.Events().TryRead(out _))
                        {
                            n++;
                        }
                        bool open = !d.Events().Completion.IsCompleted;
                        got = $"events => {n} {(open ? "true" : "false")}";
                        break;
                    }
                    case "close":
                        d.Close();
                        got = "close => ok";
                        break;
                    default:
                        throw new InvalidDataException(want);
                }
                Assert.Equal(want, got);
            }
            d.Close();
            ep.Close();
            i++;
            runs++;
        }
        Assert.Equal(12, runs);
    }

    [Fact]
    public void ReadBlocksUntilClose()
    {
        var ep = ChannelLink.New(4, 1420, default);
        Device d = Wgtun.New(ep, "wg");
        Exception? err = null;
        var t = new Thread(() => err = d.Read(new Memory<byte>[] { new byte[100] }, new int[1], 0, out _));
        t.Start();
        Thread.Sleep(20);
        d.Close();
        t.Join();
        Assert.Same(Wgtun.ErrClosed, err);
        Assert.True(d.Events().Completion.IsCompleted);
    }

    [Fact]
    public void ReadWriteDoNotAllocate()
    {
        var ep = ChannelLink.New(4, 1420, default);
        var sink = new NullSink();
        ep.Attach(sink);
        Device d = Wgtun.New(ep, "wg");
        Memory<byte>[] bufs = [new byte[1500]];
        int[] sizes = new int[1];
        byte[] ip4 = new byte[60];
        ip4[0] = 0x45;
        ReadOnlyMemory<byte>[] wbufs = [ip4];
        byte[] payload = new byte[64];
        PacketBufferList l = default;
        long measured = 0;
        void Once()
        {
            PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(payload) });
            l.PushBack(pkt);
            ep.WritePackets(l, out _);
            l.Reset();
            long before = Alloc.Now;
            Exception? re = d.Read(bufs, sizes, 0, out _);
            Exception? we = d.Write(wbufs, 0, out _);
            measured += Alloc.Now - before;
            if (re is not null || we is not null)
            {
                throw new InvalidOperationException("read or write failed");
            }
        }
        for (int k = 0; k < 10; k++)
        {
            Once();
        }
        long allocated = Alloc.MinWindows(() =>
        {
            measured = 0;
            for (int k = 0; k < 1000; k++)
            {
                Once();
            }
            return measured;
        });
        d.Close();
        Assert.Equal(0, allocated);
    }

    private sealed class NullSink : INetworkDispatcher
    {
        public void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
        {
        }

        public void DeliverLinkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
        {
        }
    }
}
