// Differential tests for pkg/tcpip/link/xdp. They replay
// tests/golden/xdplink/link.txt from oracle/xdplinkshadow/emit.go: an
// endpoint over rings in pinned memory, driven by the same test-side kernel
// model, with a pipe as the polled descriptor.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Interop;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using Gvx.Xdp;
using LinkXdp = Gvx.Tcpip.Link.Xdp;
using StopFd = Gvx.Tcpip.Link.StopFD.StopFD;

namespace Gvx.Tests;

public class XdpLinkGoldenTests
{
    private const ulong FnvInit = 14695981039346656037;
    private const int DescOff = 64;
    private static readonly LinkAddress MacA = new([2, 0, 0, 0, 0, 1]);
    private static readonly LinkAddress MacB = new([2, 0, 0, 0, 0, 2]);

    private static ulong Fnv(ulong h, ReadOnlySpan<byte> b)
    {
        foreach (byte c in b)
        {
            h ^= c;
            h *= 1099511628211;
        }
        return h;
    }

    private sealed class Ring(string spec, int n, int descSize)
    {
        private readonly int[] _p = spec.Split('.').Select(int.Parse).ToArray();
        public readonly byte[] Mem = GC.AllocateArray<byte>(DescOff + n * descSize, pinned: true);

        public int Prod => _p[0];

        public int Cons => _p[1];

        public nint Addr => Marshal.UnsafeAddrOfPinnedArrayElement(Mem, 0);

        public XDPRingOffset Off => new() { Producer = (ulong)_p[0], Consumer = (ulong)_p[1], Flags = (ulong)_p[2], Desc = DescOff };

        public uint Word(int off) => Volatile.Read(ref MemoryMarshal.Cast<byte, uint>(Mem.AsSpan(off, 4))[0]);

        public void SetWord(int off, uint v) => Volatile.Write(ref MemoryMarshal.Cast<byte, uint>(Mem.AsSpan(off, 4))[0], v);

        public Span<byte> At(uint i, uint mask) => Mem.AsSpan(DescOff + (int)(i & mask) * descSize);
    }

    private sealed class Sink : INetworkDispatcher
    {
        private readonly List<string> _got = [];

        public void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
        {
            byte[] data = pkt.Data().AsRange().ToSlice() ?? [];
            string line = $"{(uint)protocol}.{pkt.Size()}.{Convert.ToHexStringLower(pkt.LinkHeader().Slice())}.{data.Length}.{Fnv(FnvInit, data):x16}";
            lock (_got)
            {
                _got.Add(line);
            }
        }

        public void DeliverLinkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
        {
        }

        public List<string> Take()
        {
            lock (_got)
            {
                List<string> g = [.. _got];
                _got.Clear();
                return g;
            }
        }
    }

    [Fact]
    public void LinkGolden()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "AF_XDP is Linux only");
        string[] lines = Golden.Lines("xdplink", "link.txt");
        int i = 0;
        int run = 0;
        while (i < lines.Length)
        {
            string[] head = lines[i++].Split(' ');
            Assert.Equal("run", head[0]);
            const uint FrameSize = 2048;
            uint nframes = uint.Parse(head[1]);
            uint ndesc = uint.Parse(head[2]);
            uint mask = ndesc - 1;
            var fr = new Ring(head[3], (int)ndesc, 8);
            var rx = new Ring(head[4], (int)ndesc, 16);
            var tx = new Ring(head[5], (int)ndesc, 16);
            var cr = new Ring(head[6], (int)ndesc, 8);
            Ring[] rings = [fr, rx, tx, cr];
            byte[] umemMem = GC.AllocateArray<byte>((int)(nframes * FrameSize), pinned: true);
            var cb = new ControlBlock
            {
                UMEM = new Umem(Marshal.UnsafeAddrOfPinnedArrayElement(umemMem, 0), (ulong)umemMem.Length, 0, nframes, FrameSize),
            };
            cb.Fill.Init(fr.Addr, (ulong)fr.Mem.Length, fr.Off, ndesc);
            cb.Completion.Init(cr.Addr, (ulong)cr.Mem.Length, cr.Off, ndesc);
            cb.RX.Init(rx.Addr, (ulong)rx.Mem.Length, rx.Off, ndesc);
            cb.TX.Init(0, tx.Addr, (ulong)tx.Mem.Length, tx.Off, ndesc);

            Assert.Equal(0, Posix.Pipe2(0x80000 /* O_CLOEXEC */, out int pr, out int pw));
            StopFd sfd = StopFd.New();
            string? closedWith = null;
            using var closedEv = new ManualResetEventSlim();
            var ep = new LinkXdp.Endpoint(pr, cb, sfd, LinkEndpointCapabilities.CapabilityResolutionRequired, e =>
            {
                closedWith = e?.GetType().Name ?? "<nil>";
                closedEv.Set();
            }, MacA);
            cb.UMEM.Lock();
            cb.Fill.FillAll(cb.UMEM);
            cb.UMEM.Unlock();
            var sink = new Sink();
            ep.Attach(sink);

            string State()
            {
                ulong h = FnvInit;
                foreach (Ring q in rings)
                {
                    h = Fnv(h, q.Mem);
                }
                h = Fnv(h, umemMem);
                h = Fnv(h, MemoryMarshal.AsBytes(cb.UMEM._frameAddresses.AsSpan()));
                return $"{cb.Fill._cachedProducer} {cb.Fill._cachedConsumer} {cb.RX._cachedProducer} {cb.RX._cachedConsumer} " +
                    $"{cb.TX._cachedProducer} {cb.TX._cachedConsumer} {cb.Completion._cachedProducer} {cb.Completion._cachedConsumer} " +
                    $"{cb.UMEM._nFreeFrames} {h:x16}";
            }

            byte seq = (byte)run;
            while (!lines[i].StartsWith("closed ", StringComparison.Ordinal))
            {
                string want = lines[i++];
                string[] f = want[..want.IndexOf(" =>", StringComparison.Ordinal)].Split(' ');
                string res;
                switch (f[0])
                {
                    case "write":
                    {
                        PacketBufferList pkts = default;
                        if (f[1] != "-")
                        {
                            foreach (string spec in f[1].Split(','))
                            {
                                string[] p = spec.Split('.');
                                int resv = int.Parse(p[0]);
                                int h = int.Parse(p[1]);
                                var buf = default(Gvx.Buffer);
                                if (p[3] != "-")
                                {
                                    foreach (string sz in p[3].Split('/'))
                                    {
                                        byte[] b = new byte[int.Parse(sz)];
                                        for (int k = 0; k < b.Length; k++)
                                        {
                                            b[k] = ++seq;
                                        }
                                        buf.Append(View.NewWithData(b));
                                    }
                                }
                                PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = resv, Payload = buf });
                                if (h > 0)
                                {
                                    Span<byte> nh = pkt.NetworkHeader().Push(h);
                                    for (int k = 0; k < nh.Length; k++)
                                    {
                                        nh[k] = ++seq;
                                    }
                                }
                                pkt.NetworkProtocolNumber = (NetworkProtocolNumber)uint.Parse(p[2]);
                                pkt.EgressRoute.LocalLinkAddress = MacA;
                                pkt.EgressRoute.RemoteLinkAddress = MacB;
                                ep.AddHeader(pkt);
                                pkts.PushBack(pkt);
                            }
                        }
                        Error? err = ep.WritePackets(pkts, out long n);
                        pkts.Reset();
                        res = $"{n} {(err is null ? "ok" : err.GetType().Name)}";
                        break;
                    }
                    case "ktx":
                    {
                        int n = int.Parse(f[1]);
                        var sent = new List<string>();
                        for (int j = 0; j < n; j++)
                        {
                            uint tp = tx.Word(tx.Prod), tc = tx.Word(tx.Cons);
                            uint cp = cr.Word(cr.Prod), cc = cr.Word(cr.Cons);
                            if (tp == tc || cp - cc >= ndesc)
                            {
                                break;
                            }
                            Span<byte> d = tx.At(tc, mask);
                            ulong addr = BinaryPrimitives.ReadUInt64LittleEndian(d);
                            uint l = BinaryPrimitives.ReadUInt32LittleEndian(d[8..]);
                            sent.Add($"{addr}.{l}.{Fnv(FnvInit, umemMem.AsSpan((int)addr, (int)l)):x16}");
                            BinaryPrimitives.WriteUInt64LittleEndian(cr.At(cp, mask), addr);
                            tx.SetWord(tx.Cons, tc + 1);
                            cr.SetWord(cr.Prod, cp + 1);
                        }
                        res = sent.Count == 0 ? "-" : string.Join(',', sent);
                        break;
                    }
                    case "krx":
                    {
                        uint rp = rx.Word(rx.Prod);
                        int moved = 0;
                        foreach (string spec in f[1].Split(','))
                        {
                            string[] p = spec.Split('.');
                            int off = int.Parse(p[0]);
                            int l = int.Parse(p[1]);
                            ushort typ = ushort.Parse(p[2]);
                            uint fp = fr.Word(fr.Prod), fc = fr.Word(fr.Cons);
                            if (fp == fc || rp - rx.Word(rx.Cons) >= ndesc)
                            {
                                break;
                            }
                            ulong addr = BinaryPrimitives.ReadUInt64LittleEndian(fr.At(fc, mask)) & ~(ulong)(FrameSize - 1);
                            Span<byte> frame = umemMem.AsSpan((int)addr + off, l);
                            MacA.AsSpan().CopyTo(frame);
                            MacB.AsSpan().CopyTo(frame[6..]);
                            BinaryPrimitives.WriteUInt16BigEndian(frame[12..], typ);
                            for (int k = 14; k < frame.Length; k++)
                            {
                                frame[k] = ++seq;
                            }
                            Span<byte> d = rx.At(rp, mask);
                            BinaryPrimitives.WriteUInt64LittleEndian(d, addr + (ulong)off);
                            BinaryPrimitives.WriteUInt32LittleEndian(d[8..], (uint)l);
                            BinaryPrimitives.WriteUInt32LittleEndian(d[12..], 0);
                            fr.SetWord(fr.Cons, fc + 1);
                            rp++;
                            moved++;
                        }
                        List<string> got = [];
                        if (moved > 0)
                        {
                            rx.SetWord(rx.Prod, rp);
                            Assert.Equal(1, Posix.Write(pw, [1]));
                            DateTime deadline = DateTime.UtcNow.AddMinutes(1);
                            while (rx.Word(rx.Cons) != rp)
                            {
                                Assert.True(DateTime.UtcNow < deadline, "dispatcher stalled");
                                Thread.Sleep(0);
                            }
                            Span<byte> one = stackalloc byte[1];
                            Assert.Equal(1, Posix.Read(pr, one));
                            got = sink.Take();
                        }
                        res = $"{moved} {(got.Count == 0 ? "-" : string.Join(',', got))}";
                        break;
                    }
                    default:
                        throw new InvalidDataException(want);
                }
                Assert.Equal(want, $"{string.Join(' ', f)} => {res} | {State()}");
            }
            Posix.Close(pw);
            Assert.True(closedEv.Wait(TimeSpan.FromMinutes(1), TestContext.Current.CancellationToken));
            Assert.Equal(lines[i++], $"closed {closedWith}");
            ep.Wait();
            Posix.Close(pr);
            sfd.Close();
            Assert.Equal("end", lines[i++]);
            run++;
        }
        Assert.Equal(30, run);
    }

    [Fact]
    public void DetachStopsDispatcher()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "AF_XDP is Linux only");
        byte[] mem = GC.AllocateArray<byte>(64 + 16 * 4, pinned: true);
        byte[] umem = GC.AllocateArray<byte>(4 * 2048, pinned: true);
        nint A(byte[] b) => Marshal.UnsafeAddrOfPinnedArrayElement(b, 0);
        var off = new XDPRingOffset { Producer = 0, Consumer = 4, Flags = 8, Desc = 64 };
        var cb = new ControlBlock { UMEM = new Umem(A(umem), (ulong)umem.Length, 0, 4, 2048) };
        cb.RX.Init(A(mem), (ulong)mem.Length, off, 4);
        Assert.Equal(0, Posix.Pipe2(0x80000, out int pr, out int pw));
        Error? closed = null;
        bool called = false;
        var ep = new LinkXdp.Endpoint(pr, cb, StopFd.New(), 0, e =>
        {
            closed = e;
            called = true;
        }, MacA);
        ep.Attach(new Sink());
        Assert.True(ep.IsAttached());
        ep.Attach(null);
        Assert.False(ep.IsAttached());
        Assert.True(called);
        Assert.Null(closed);
        ep.Close();
        Posix.Close(pr);
        Posix.Close(pw);
        Assert.Equal(LinkXdp.Xdp.MTU, ep.MTU());
        Assert.Equal(14, ep.MaxHeaderLength());
    }

    [Fact]
    public void WriteDoesNotAllocate()
    {
        const uint N = 64;
        byte[] tx = GC.AllocateArray<byte>(64 + (int)N * 16, pinned: true);
        byte[] cr = GC.AllocateArray<byte>(64 + (int)N * 8, pinned: true);
        byte[] umem = GC.AllocateArray<byte>(128 * 2048, pinned: true);
        nint A(byte[] b) => Marshal.UnsafeAddrOfPinnedArrayElement(b, 0);
        var off = new XDPRingOffset { Producer = 0, Consumer = 4, Flags = 8, Desc = 64 };
        var cb = new ControlBlock { UMEM = new Umem(A(umem), (ulong)umem.Length, 0, 128, 2048) };
        cb.TX.Init(0, A(tx), (ulong)tx.Length, off, N);
        cb.Completion.Init(A(cr), (ulong)cr.Length, off, N);
        var ep = new LinkXdp.Endpoint(-1, cb, default, 0, null, MacA);
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
        {
            ReserveHeaderBytes = 14,
            Payload = Gvx.Buffer.MakeWithData(new byte[64]),
        });
        pkt.EgressRoute.LocalLinkAddress = MacA;
        pkt.EgressRoute.RemoteLinkAddress = MacB;
        ep.AddHeader(pkt);
        var list = new PacketBufferList();
        list.PushBack(pkt);
        void Once()
        {
            Assert.Null(ep.WritePackets(list, out _));
            // Kernel: send the descriptor and complete it.
            uint tc = BinaryPrimitives.ReadUInt32LittleEndian(tx.AsSpan(4));
            ulong addr = BinaryPrimitives.ReadUInt64LittleEndian(tx.AsSpan(64 + (int)(tc & (N - 1)) * 16));
            BinaryPrimitives.WriteUInt32LittleEndian(tx.AsSpan(4), tc + 1);
            uint cp = BinaryPrimitives.ReadUInt32LittleEndian(cr);
            BinaryPrimitives.WriteUInt64LittleEndian(cr.AsSpan(64 + (int)(cp & (N - 1)) * 8), addr);
            BinaryPrimitives.WriteUInt32LittleEndian(cr, cp + 1);
        }
        Once();
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int k = 0; k < 1000; k++)
        {
            Once();
        }
        Assert.Equal(0, GC.GetAllocatedBytesForCurrentThread() - before);
        list.Reset();
    }

    [Fact]
    public void LiveNew()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "AF_XDP is Linux only");
        int fd = Posix.Socket(XdpConsts.AF_XDP, 3, 0);
        Assert.SkipWhen(fd < 0, $"AF_XDP sockets need CAP_NET_RAW and kernel support (socket: errno {-fd})");
        try
        {
            ILinkEndpoint ep;
            try
            {
                ep = LinkXdp.Xdp.New(new LinkXdp.Options { FD = fd, Address = MacA, TXChecksumOffload = true });
            }
            catch (IOException e)
            {
                Assert.Skip($"AF_XDP setup is not permitted here: {e.Message}");
                return;
            }
            Assert.Equal(LinkEndpointCapabilities.CapabilityResolutionRequired | LinkEndpointCapabilities.CapabilityTXChecksumOffload, ep.Capabilities());
            Assert.Equal(MacA, ep.LinkAddress());
            Assert.False(ep.IsAttached());
            ep.Close();
        }
        finally
        {
            Posix.Close(fd);
        }
    }
}
