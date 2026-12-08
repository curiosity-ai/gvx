// C# twins of BenchmarkNetbackendLink and BenchmarkNetbackendPolicy in
// oracle/bench_netbe_test.go. The link runs over a synchronous in-memory
// pipe, as Go's net.Pipe. A round trip makes six handoffs between three
// threads; without the pipe's spin, each costs a futex sleep and wakeup.

using System.Buffers.Binary;
using System.Net;
using BenchmarkDotNet.Attributes;
using Gvx.Netbackend;
using Gvx.Tcpip;
using Gvx.Tcpip.Adapters.Gonet;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Stack;
using NetStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Benchmarks;

/// <summary>A synchronous duplex in-memory pipe: Write returns once the peer read every byte.</summary>
internal sealed class BenchPipe
{
    internal sealed class Direction
    {
        public readonly object Mu = new();
        public byte[] Data = new byte[70000];
        public int Len;
        public int Offset;
        public bool Full;
        public bool Closed;
    }

    public sealed class End(Direction @in, Direction @out) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            SpinUntilFull(@in);
            lock (@in.Mu)
            {
                while (!@in.Full)
                {
                    if (@in.Closed)
                    {
                        return 0;
                    }
                    Monitor.Wait(@in.Mu);
                }
                int n = Math.Min(buffer.Length, @in.Len - @in.Offset);
                @in.Data.AsSpan(@in.Offset, n).CopyTo(buffer);
                @in.Offset += n;
                if (@in.Offset == @in.Len)
                {
                    Volatile.Write(ref @in.Full, false);
                    Monitor.PulseAll(@in.Mu);
                }
                return n;
            }
        }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            lock (@out.Mu)
            {
                while (@out.Full && !@out.Closed)
                {
                    Monitor.Wait(@out.Mu);
                }
                if (@out.Closed)
                {
                    throw new IOException("io: read/write on closed pipe");
                }
                buffer.CopyTo(@out.Data);
                @out.Len = buffer.Length;
                @out.Offset = 0;
                Volatile.Write(ref @out.Full, buffer.Length > 0);
                Monitor.PulseAll(@out.Mu);
            }
            SpinUntilDrained(@out);
            lock (@out.Mu)
            {
                while (@out.Full && !@out.Closed)
                {
                    Monitor.Wait(@out.Mu);
                }
            }
        }

        public override void Flush()
        {
        }

        // net.Pipe parks a goroutine, which costs Go a fraction of a thread
        // wakeup. The pipe spins for up to 50 us before it blocks, as Go's
        // scheduler spins idle threads before it parks them.
        private static readonly long s_spinTicks = System.Diagnostics.Stopwatch.Frequency / 20_000;

        private static void SpinUntilFull(Direction d)
        {
            long until = System.Diagnostics.Stopwatch.GetTimestamp() + s_spinTicks;
            while (!Volatile.Read(ref d.Full) && !Volatile.Read(ref d.Closed) && System.Diagnostics.Stopwatch.GetTimestamp() < until)
            {
                Thread.SpinWait(20);
            }
        }

        private static void SpinUntilDrained(Direction d)
        {
            long until = System.Diagnostics.Stopwatch.GetTimestamp() + s_spinTicks;
            while (Volatile.Read(ref d.Full) && !Volatile.Read(ref d.Closed) && System.Diagnostics.Stopwatch.GetTimestamp() < until)
            {
                Thread.SpinWait(20);
            }
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            foreach (Direction d in new[] { @in, @out })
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

[Config(typeof(PortConfig))]
public class NetbackendBench
{
    private BenchPipe.End _peer = null!;
    private PacketLink _pl = null!;
    private UdpConn _uc = null!;
    private byte[] _wire = null!;
    private readonly byte[] _reply = new byte[100];
    private readonly IPEndPoint _dst = new(IPAddress.Parse("10.0.2.2"), 53);
    private readonly byte[] _buf = new byte[2000];
    private readonly byte[] _in = new byte[2000];
    private readonly byte[] _hdr = new byte[4];
    private NATPolicy _policy = null!;
    private NATPolicyFlow _flow;

    [GlobalSetup]
    public void Setup()
    {
        (BenchPipe.End peer, BenchPipe.End conn) = BenchPipe.Create();
        _peer = peer;
        if (PacketLink.NewPacketLinkStack(new PacketLinkConfig { Conn = conn }, out NetStack? s, out PacketLink? pl) is not null)
        {
            throw new InvalidOperationException("NewPacketLinkStack");
        }
        _pl = pl!;
        _uc = Gonet.DialUDP(s!, new FullAddress { NIC = (NICID)2, Addr = Address.AddrFrom4(10, 0, 2, 15), Port = 7000 }, null, Ipv4.ProtocolNumber);
        byte[] payload = new byte[100];
        for (int i = 0; i < 100; i++)
        {
            payload[i] = (byte)((i * 7) + 1);
            _reply[i] = (byte)((i * 7) + 2);
        }
        byte[] frame = UdpFrame(payload);
        _wire = new byte[4 + frame.Length];
        BinaryPrimitives.WriteUInt32BigEndian(_wire, (uint)frame.Length);
        frame.CopyTo(_wire, 4);

        var cfg = new NATPolicyConfig { Egress = { Default = "deny" }, Ingress = { Default = "deny" } };
        foreach (string c in (string[])["192.168.0.0/16", "172.16.0.0/12", "fd00::/8", "1.2.3.4", "8.8.8.8", "9.9.9.9", "10.1.0.0/16"])
        {
            cfg.Egress.Rules.Add(new NATPolicyRule("deny", c, "udp"));
        }
        cfg.Egress.Rules.Add(new NATPolicyRule("allow", "10.0.0.0/8", "tcp", "1-1024"));
        if (NatPolicy.CompileNATPolicy(cfg, out CompiledNATPolicy? compiled) is not null)
        {
            throw new InvalidOperationException("compile");
        }
        _policy = new NATPolicy(compiled, default);
        _flow = new NATPolicyFlow(NATPolicyDirection.Egress, 6, GoNetip.ParseAddr("10.0.2.15"), GoNetip.ParseAddr("10.1.2.3"), default, 80, true);
    }

    private static byte[] UdpFrame(byte[] payload)
    {
        int total = Header.IPv4MinimumSize + Header.UDPMinimumSize + payload.Length;
        byte[] b = new byte[total];
        var ip = new IPv4(b);
        ip.Encode(new IPv4Fields
        {
            TotalLength = (ushort)total,
            TTL = 64,
            Protocol = (byte)Header.UDPProtocolNumber,
            SrcAddr = Address.AddrFrom4(10, 0, 2, 2),
            DstAddr = Address.AddrFrom4(10, 0, 2, 15),
        });
        ip.SetChecksum((ushort)~ip.CalculateChecksum());
        var u = new UDP(b.AsSpan(Header.IPv4MinimumSize));
        u.Encode(new UDPFields { SrcPort = 53, DstPort = 7000, Length = (ushort)(Header.UDPMinimumSize + payload.Length) });
        payload.CopyTo(u.Payload());
        ushort xsum = Header.PseudoHeaderChecksum(Header.UDPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), (ushort)(Header.UDPMinimumSize + payload.Length));
        xsum = Gvx.Tcpip.Checksum.Calculate(payload, xsum);
        u.SetChecksum((ushort)~u.CalculateChecksum(xsum));
        return b;
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _uc.Dispose();
        _pl.Close();
        _peer.Dispose();
    }

    [Benchmark(Description = "NetbackendLink/RoundTrip")]
    public int RoundTrip()
    {
        _peer.Write(_wire);
        _uc.ReadFrom(_buf, out _);
        _uc.WriteTo(_reply, _dst);
        _peer.ReadExactly(_hdr);
        int n = (int)BinaryPrimitives.ReadUInt32BigEndian(_hdr);
        _peer.ReadExactly(_in.AsSpan(0, n));
        return n;
    }

    [Benchmark(Description = "NetbackendPolicy/Allows")]
    public int Allows()
    {
        int n = 0;
        for (int i = 0; i < 1024; i++)
        {
            if (_policy.Allows(_flow))
            {
                n++;
            }
        }
        return n;
    }
}
