// Replays tests/golden/netbe_link/link.txt (oracle/golden_netbe_link.go):
// pkg/netbackend's PacketLink over a synchronous in-memory pipe, as Go's
// net.Pipe, driven from the peer end.

using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Text;
using Gvx.Errors;
using Gvx.Netbackend;
using Gvx.Tcpip;
using Gvx.Tcpip.Adapters.Gonet;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Stack;
using NetStack = Gvx.Tcpip.Stack.Stack;
using TuningValues = Gvx.Tuning.Values;

namespace Gvx.Tests;

/// <summary>A synchronous duplex in-memory pipe, like Go's net.Pipe: Write returns once the peer read every byte.</summary>
internal sealed class SyncPipe
{
    internal sealed class Direction
    {
        public readonly object Mu = new();
        public byte[]? Data;
        public int Offset;
        public bool Closed;
    }

    public sealed class End : Stream
    {
        private readonly Direction _in;
        private readonly Direction _out;

        internal End(Direction @in, Direction @out)
        {
            _in = @in;
            _out = @out;
        }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public int ReadTimeoutMs = Timeout.Infinite;

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            lock (_in.Mu)
            {
                while (_in.Data is null)
                {
                    if (_in.Closed)
                    {
                        return 0;
                    }
                    if (!Monitor.Wait(_in.Mu, ReadTimeoutMs))
                    {
                        throw new IOException("read timeout");
                    }
                }
                int n = Math.Min(buffer.Length, _in.Data.Length - _in.Offset);
                _in.Data.AsSpan(_in.Offset, n).CopyTo(buffer);
                _in.Offset += n;
                if (_in.Offset == _in.Data.Length)
                {
                    _in.Data = null;
                    Monitor.PulseAll(_in.Mu);
                }
                return n;
            }
        }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            lock (_out.Mu)
            {
                while (_out.Data is not null && !_out.Closed)
                {
                    Monitor.Wait(_out.Mu);
                }
                if (_out.Closed)
                {
                    throw new IOException("io: read/write on closed pipe");
                }
                if (buffer.Length == 0)
                {
                    return;
                }
                _out.Data = buffer.ToArray();
                _out.Offset = 0;
                Monitor.PulseAll(_out.Mu);
                while (_out.Data is not null && !_out.Closed)
                {
                    Monitor.Wait(_out.Mu);
                }
                if (_out.Data is not null)
                {
                    throw new IOException("io: read/write on closed pipe");
                }
            }
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            foreach (Direction d in new[] { _in, _out })
            {
                lock (d.Mu)
                {
                    d.Closed = true;
                    Monitor.PulseAll(d.Mu);
                }
            }
            base.Dispose(disposing);
        }
    }

    public static (End A, End B) Create()
    {
        var ab = new Direction();
        var ba = new Direction();
        return (new End(ba, ab), new End(ab, ba));
    }
}

public sealed class NetbackendLinkGoldenTests
{
    private static string Err(GoError? e) => e is null ? "ok" : "err " + GoText.Quote(e.Message);

    private static string FrameText(byte[] p)
    {
        if (p.Length == 0)
        {
            return "empty";
        }
        switch (p[0] >> 4)
        {
            case 4:
            {
                var h = new IPv4(p);
                if (!h.IsValid(p.Length))
                {
                    return "v4-invalid " + Convert.ToHexStringLower(p);
                }
                return $"v4 tos={h.TOS().Tos} len={h.TotalLength()} flags={h.Flags()} off={h.FragmentOffset()} ttl={h.TTL()} proto={h.Protocol()} src={h.SourceAddress()} dst={h.DestinationAddress()} csum={(h.IsChecksumValid() ? "true" : "false")} payload={Convert.ToHexStringLower(h.Payload())}";
            }
            case 6:
                return "v6 " + Convert.ToHexStringLower(p);
        }
        return "other " + Convert.ToHexStringLower(p);
    }

    private static byte[] Pattern(int n, byte seed)
    {
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++)
        {
            b[i] = (byte)((i * 7) + seed);
        }
        return b;
    }

    private static PacketLinkConfig ConfigFor(string name, Stream c) => name switch
    {
        "default" => new() { Conn = c },
        "mtu67" => new() { Conn = c, MTU = 67 },
        "mtu65536" => new() { Conn = c, MTU = 65536 },
        "mtu68" => new() { Conn = c, MTU = 68 },
        "guest6" => new() { Conn = c, GuestIPv4 = GoNetip.ParsePrefix("fd00::1/64") },
        "guest0" => new() { Conn = c, GuestIPv4 = GoNetip.ParsePrefix("0.0.0.0/24") },
        "guestbits0" => new() { Conn = c, GuestIPv4 = GoNetip.ParsePrefix("10.1.2.3/0") },
        "guestmapped" => new() { Conn = c, GuestIPv4 = GoNetip.ParsePrefix("::ffff:10.1.2.3/120") },
        "gwsame" => new() { Conn = c, GatewayIPv4 = GoNetip.ParseAddr("10.0.2.15") },
        "gw6" => new() { Conn = c, GatewayIPv4 = GoNetip.ParseAddr("fd00::1") },
        "gw0" => new() { Conn = c, GatewayIPv4 = GoNetip.ParseAddr("0.0.0.0") },
        "dnszone" => new() { Conn = c, DNSServers = [GoNetip.ParseAddr("fe80::1%eth0")] },
        "dnsinvalid" => new() { Conn = c, DNSServers = [default] },
        "dns" => new() { Conn = c, DNSServers = [GoNetip.ParseAddr("1.1.1.1"), GoNetip.ParseAddr("::ffff:8.8.8.8"), GoNetip.ParseAddr("2001:db8::53")] },
        "nil" => new(),
        _ => throw new ArgumentException(name),
    };

    [Fact]
    public void Link()
    {
        string[] lines = Golden.Lines("netbe_link", "link.txt");
        int i = 0;
        while (i < lines.Length && lines[i].StartsWith("config ", StringComparison.Ordinal))
        {
            string name = lines[i].Split(' ')[1];
            (SyncPipe.End a, SyncPipe.End b) = SyncPipe.Create();
            GoError? err = PacketLink.NewPacketLinkStack(ConfigFor(name, a), out _, out PacketLink? pl);
            string res = err is null ? "ok " + GoText.Quote(pl!.GuestResolvConf()) : Err(err);
            pl?.Close();
            b.Dispose();
            Assert.Equal(lines[i], $"config {name} -> {res}");
            i++;
        }
        while (i < lines.Length)
        {
            i = Scenario(lines, i);
        }
    }

    private static int Scenario(string[] lines, int i)
    {
        string head = lines[i++];
        string[] f = head.Split(' ');
        uint mtu = uint.Parse(f[2]["mtu=".Length..], CultureInfo.InvariantCulture);
        string gw = f[3]["gw=".Length..].Trim('"');
        string queue = f[4]["queue=".Length..].Trim('"');
        (SyncPipe.End peer, SyncPipe.End conn) = SyncPipe.Create();
        var cfg = new PacketLinkConfig { Conn = conn, MTU = mtu };
        if (gw.Length != 0)
        {
            cfg.GatewayIPv4 = GoNetip.ParseAddr(gw);
        }
        if (queue.Length != 0)
        {
            cfg.Tuning = default(TuningValues).Set("net.link.queue_length", queue);
        }
        Assert.Null(PacketLink.NewPacketLinkStack(cfg, out NetStack? s, out PacketLink? pl));
        UdpConn uc = Gonet.DialUDP(s!, new FullAddress { NIC = (NICID)Netbackend.Netbackend.Eth0NICID, Addr = Address.AddrFrom4(10, 0, 2, 15), Port = 7000 }, null, Ipv4.ProtocolNumber);
        var guestEP = new IPEndPoint(IPAddress.Parse("10.0.2.15"), 7000);

        void WriteFrame(byte[] p)
        {
            byte[] fr = new byte[4 + p.Length];
            BinaryPrimitives.WriteUInt32BigEndian(fr, (uint)p.Length);
            p.CopyTo(fr, 4);
            peer.Write(fr);
        }

        byte[] ReadFrame()
        {
            byte[] hdr = new byte[4];
            peer.ReadExactly(hdr);
            byte[] p = new byte[BinaryPrimitives.ReadUInt32BigEndian(hdr)];
            peer.ReadExactly(p);
            return p;
        }

        byte[] sentinelIn = UdpFrame("10.9.9.9", 9, Pattern(0, 0), "S"u8.ToArray());
        var frames = new Queue<string>();
        bool outSynced = false;
        while (true)
        {
            string line = lines[i++];
            string[] g = line.Split(' ');
            string got;
            switch (g[0])
            {
                case "scenario":
                    throw new InvalidOperationException("missing end");
                case "in":
                    WriteFrame(Convert.FromHexString(g[1]));
                    got = line;
                    break;
                case "syncin":
                {
                    WriteFrame(sentinelIn);
                    var sb = new List<string>();
                    byte[] buf = new byte[70000];
                    while (true)
                    {
                        int n = uc.ReadFrom(buf, out IPEndPoint? from);
                        if (from!.ToString() == "10.9.9.9:9")
                        {
                            break;
                        }
                        sb.Add($"{from}:{Convert.ToHexStringLower(buf.AsSpan(0, n))}");
                    }
                    got = $"syncin [{string.Join(' ', sb)}]";
                    break;
                }
                case "out":
                {
                    IPEndPoint dst = IPEndPoint.Parse(g[1]);
                    int n = int.Parse(g[2], CultureInfo.InvariantCulture);
                    byte seed = byte.Parse(g[3], CultureInfo.InvariantCulture);
                    string res;
                    try
                    {
                        uc.WriteTo(Pattern(n, seed), dst);
                        res = "ok";
                    }
                    catch (GonetException e)
                    {
                        res = "err " + GoText.Quote(e.Message);
                    }
                    got = $"out {g[1]} {n} {seed} -> {res}";
                    outSynced = false;
                    break;
                }
                case "self":
                {
                    byte[] buf = new byte[70000];
                    int n = uc.ReadFrom(buf, out IPEndPoint? from);
                    got = $"self {from} {Convert.ToHexStringLower(buf.AsSpan(0, n))}";
                    break;
                }
                case "frame":
                case "syncout":
                {
                    if (!outSynced)
                    {
                        uc.WriteTo("S"u8.ToArray(), new IPEndPoint(IPAddress.Parse("10.9.9.9"), 9));
                        while (true)
                        {
                            byte[] p = ReadFrame();
                            if (p.Length >= 29 && new IPv4(p).DestinationAddress() == Address.AddrFrom4(10, 9, 9, 9))
                            {
                                break;
                            }
                            frames.Enqueue("frame " + FrameText(p));
                        }
                        outSynced = true;
                    }
                    if (g[0] == "frame")
                    {
                        got = frames.Count > 0 ? frames.Dequeue() : "missing frame";
                    }
                    else
                    {
                        got = frames.Count == 0 ? "syncout" : "extra " + frames.Dequeue();
                        outSynced = false;
                    }
                    break;
                }
                case "quiesce":
                    pl!.QuiesceForSave();
                    got = "quiesce";
                    break;
                case "resume":
                    Assert.Null(pl!.ResumeAfterSave());
                    got = "resume";
                    outSynced = false;
                    break;
                case "badframe":
                {
                    uint bad = uint.Parse(g[1], CultureInfo.InvariantCulture);
                    byte[] hdr = new byte[4];
                    BinaryPrimitives.WriteUInt32BigEndian(hdr, bad);
                    bool wok = true;
                    try
                    {
                        peer.Write(hdr);
                    }
                    catch (IOException)
                    {
                        wok = false;
                    }
                    peer.ReadTimeoutMs = 10_000;
                    bool eof = peer.Read(new byte[1]) == 0;
                    got = $"badframe {bad} -> write={(wok ? "true" : "false")} eof={(eof ? "true" : "false")}";
                    break;
                }
                case "end":
                    uc.Dispose();
                    pl!.Close();
                    peer.Dispose();
                    Assert.Equal(line, $"end {g[1]} stack={(pl.Stack() is null ? "true" : "false")}");
                    return i;
                default:
                    throw new InvalidOperationException("unknown line " + line);
            }
            Assert.Equal(line, got);
        }
    }

    // The inbound sentinel: a UDP datagram from 10.9.9.9:9 to the guest.
    private static byte[] UdpFrame(string src, ushort sport, byte[] _, byte[] payload)
    {
        int total = Header.IPv4MinimumSize + Header.UDPMinimumSize + payload.Length;
        byte[] b = new byte[total];
        var ip = new IPv4(b);
        ip.Encode(new IPv4Fields
        {
            TotalLength = (ushort)total,
            TTL = 64,
            Protocol = (byte)Header.UDPProtocolNumber,
            SrcAddr = Address.AddrFrom4(IPAddress.Parse(src).GetAddressBytes()),
            DstAddr = Address.AddrFrom4(10, 0, 2, 15),
        });
        ip.SetChecksum((ushort)~ip.CalculateChecksum());
        var u = new UDP(b.AsSpan(Header.IPv4MinimumSize));
        u.Encode(new UDPFields { SrcPort = sport, DstPort = 7000, Length = (ushort)(Header.UDPMinimumSize + payload.Length) });
        payload.CopyTo(u.Payload());
        ushort xsum = Header.PseudoHeaderChecksum(Header.UDPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), (ushort)(Header.UDPMinimumSize + payload.Length));
        xsum = Gvx.Tcpip.Checksum.Calculate(payload, xsum);
        u.SetChecksum((ushort)~u.CalculateChecksum(xsum));
        return b;
    }

    [Fact]
    public void ForwardsInboundDatagrams()
    {
        (SyncPipe.End peer, SyncPipe.End conn) = SyncPipe.Create();
        Assert.Null(PacketLink.NewPacketLinkStack(new PacketLinkConfig { Conn = conn }, out NetStack? s, out PacketLink? pl));
        UdpConn uc = Gonet.DialUDP(s!, new FullAddress { NIC = (NICID)2, Addr = Address.AddrFrom4(10, 0, 2, 15), Port = 7000 }, null, Ipv4.ProtocolNumber);
        byte[] frame = UdpFrame("10.0.2.2", 53, [], Pattern(100, 1));
        byte[] wire = new byte[4 + frame.Length];
        BinaryPrimitives.WriteUInt32BigEndian(wire, (uint)frame.Length);
        frame.CopyTo(wire, 4);
        byte[] buf = new byte[2000];
        for (int k = 0; k < 100; k++)
        {
            peer.Write(wire);
            Assert.Equal(100, uc.ReadFrom(buf, out _));
        }
        uc.Dispose();
        pl!.Close();
        peer.Dispose();
    }
}
