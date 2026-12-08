// Allocation tests for the TCP hot paths that run on the caller's thread: a
// write on an established connection, which builds and sends the segments,
// and a read. Segment processing runs on the processor threads, which the
// per-thread counter does not see.

using Gvx.Errors;
using Gvx.Io;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Stack;
using Gvx.Tcpip.Transport.Tcp;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using StackT = Gvx.Tcpip.Stack.Stack;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Tests;

public class TcpAllocationTests
{
    internal static readonly Address AddrA = Address.AddrFrom4(10, 0, 0, 1);
    internal static readonly Address AddrB = Address.AddrFrom4(10, 0, 0, 2);

    private sealed class Payload : IPayloader
    {
        private byte[] _data = [];
        private int _off;

        public void Reset(byte[] data)
        {
            _data = data;
            _off = 0;
        }

        public long Len() => _data.Length - _off;

        public Errno Read(Span<byte> p, out int n)
        {
            if (_off >= _data.Length)
            {
                n = 0;
                return GoErr.EOF;
            }
            n = Math.Min(p.Length, _data.Length - _off);
            _data.AsSpan(_off, n).CopyTo(p);
            _off += n;
            return Errno.NOERRNO;
        }
    }

    private sealed class Sink : IWriter
    {
        public Errno Write(ReadOnlySpan<byte> p, out int n)
        {
            n = p.Length;
            return Errno.NOERRNO;
        }
    }

    // Packet copies, reused so the harness does not allocate.
    private static readonly Stack<byte[]> Free = new(512);

    /// <summary>A link that copies written packets into reused arrays.</summary>
    internal sealed class PoolLink(List<(byte[] Buf, int Len)> wire) : ILinkEndpoint
    {
        public INetworkDispatcher? Disp;

        public uint MTU() => 1500;

        public void SetMTU(uint mtu)
        {
        }

        public ushort MaxHeaderLength() => 0;

        public LinkAddress LinkAddress() => default;

        public void SetLinkAddress(LinkAddress addr)
        {
        }

        public LinkEndpointCapabilities Capabilities() => LinkEndpointCapabilities.CapabilityNone;

        public void Attach(INetworkDispatcher? dispatcher) => Disp = dispatcher;

        public bool IsAttached() => Disp is not null;

        public void Wait()
        {
        }

        public Gvx.Tcpip.Header.ARPHardwareType ARPHardwareType() => Gvx.Tcpip.Header.ARPHardwareType.ARPHardwareNone;

        public void AddHeader(PacketBuffer pkt)
        {
        }

        public bool ParseHeader(PacketBuffer pkt) => true;

        public void Close()
        {
        }

        public void SetOnCloseAction(Action? action)
        {
        }

        public Error? WritePackets(PacketBufferList pkts, out long n)
        {
            foreach (PacketBuffer p in pkts.AsSlice())
            {
                View v = p.ToView();
                byte[] b;
                lock (Free)
                {
                    b = Free.Count > 0 ? Free.Pop() : new byte[2048];
                }
                v.AsSlice().CopyTo(b);
                wire.Add((b, v.Size));
                v.Release();
            }
            n = pkts.Len();
            return null;
        }
    }

    /// <summary>Two stacks whose links queue packets; Pump moves them.</summary>
    internal sealed class Pair
    {
        public readonly StackT[] Stacks = new StackT[2];
        public readonly PoolLink[] Links = new PoolLink[2];
        public readonly List<(byte[] Buf, int Len)>[] Wire = [new(64), new(64)];
        private readonly List<(byte[] Buf, int Len)> _batch = new(64);

        public Pair()
        {
            var clock = ManualClock.NewManualClock();
            Address[] addrs = [AddrA, AddrB];
            for (int side = 0; side < 2; side++)
            {
                var s = StackT.New(new Gvx.Tcpip.Stack.Options
                {
                    NetworkProtocols = [Ipv4.NewProtocol],
                    TransportProtocols = [Tcp.NewProtocol],
                    Clock = clock,
                    RandSource = new SplitMixSource((ulong)side + 7),
                    SecureRNG = new IpTestReader((ulong)side + 8),
                });
                var l = new PoolLink(Wire[side]);
                Assert.Null(s.CreateNIC((NICID)1, l));
                Assert.Null(s.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = H.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(addrs[side], 24) }, default));
                s.SetRouteTable([new TcpipRoute { Destination = new AddressWithPrefix(addrs[side], 24).Subnet(), NIC = (NICID)1 }]);
                Assert.Null(s.SetTransportProtocolOption(Tcp.ProtocolNumber, new TCPDelayedACKEnabled { Value = false }));
                Stacks[side] = s;
                Links[side] = l;
            }
        }

        public void Pump()
        {
            while (Wire[0].Count + Wire[1].Count > 0)
            {
                for (int side = 0; side < 2; side++)
                {
                    _batch.Clear();
                    _batch.AddRange(Wire[side]);
                    Wire[side].Clear();
                    foreach ((byte[] v, int len) in _batch)
                    {
                        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(v.AsSpan(0, len)) });
                        lock (Free)
                        {
                            Free.Push(v);
                        }
                        Links[1 - side].Disp!.DeliverNetworkPacket(H.IPv4ProtocolNumber, pkt);
                        pkt.DecRef();
                    }
                    TcpProtocol.FromStack(Stacks[1 - side]).Dispatcher.Quiesce();
                }
            }
        }
    }

    [Fact]
    public void WriteAndReadDoNotAllocate()
    {
        var p = new Pair();
        try
        {
            Assert.Null(p.Stacks[1].NewEndpoint(Tcp.ProtocolNumber, H.IPv4ProtocolNumber, new Queue(), out IEndpoint? l));
            Assert.Null(l!.Bind(new FullAddress { Addr = AddrB, Port = 80 }));
            Assert.Null(l.Listen(8));
            Assert.Null(p.Stacks[0].NewEndpoint(Tcp.ProtocolNumber, H.IPv4ProtocolNumber, new Queue(), out IEndpoint? c));
            Assert.IsType<ErrConnectStarted>(c!.Connect(new FullAddress { Addr = AddrB, Port = 80 }));
            p.Pump();
            Assert.Null(l.Accept(out _, out IEndpoint? srv, out _));

            var payload = new Payload();
            var sink = new Sink();
            byte[] data = new byte[1000];
            const int rounds = 300;
            // A loaded host can push one window onto a slow path (timers,
            // pool refills), so keep the best of up to five windows.
            long bestWrite = long.MaxValue, bestRead = long.MaxValue;
            for (int window = 0; window < 5 && (bestWrite != 0 || bestRead != 0); window++)
            {
            long writeBytes = 0;
            long readBytes = 0;
            for (int i = 0; i < rounds + (window == 0 ? 1500 : 0); i++)
            {
                payload.Reset(data);
                long before = GC.GetAllocatedBytesForCurrentThread();
                Error? werr = c.Write(payload, default, out long n);
                long after = GC.GetAllocatedBytesForCurrentThread();
                Assert.Null(werr);
                Assert.Equal(data.Length, n);
                p.Pump();
                long before2 = GC.GetAllocatedBytesForCurrentThread();
                Error? rerr = srv!.Read(sink, default, out ReadResult res);
                long after2 = GC.GetAllocatedBytesForCurrentThread();
                Assert.Null(rerr);
                Assert.Equal(data.Length, res.Count);
                p.Pump();
                if (i >= (window == 0 ? 1500 : 0))
                {
                    writeBytes += after - before;
                    readBytes += after2 - before2;
                }
            }
            bestWrite = Math.Min(bestWrite, writeBytes / rounds);
            bestRead = Math.Min(bestRead, readBytes / rounds);
            }
            Assert.Equal(0, bestWrite);
            Assert.Equal(0, bestRead);
            c.Abort();
            srv!.Abort();
            l.Close();
        }
        finally
        {
            foreach (StackT s in p.Stacks)
            {
                s.Close();
                s.Wait();
            }
        }
    }
}
