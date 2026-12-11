// Differential tests for pkg/xdp. They replay tests/golden/xdp from
// oracle/golden_xdp.go: random operation sequences over the four rings and
// the UMEM in pinned memory, with the same test-side kernel model, plus the
// pin paths. A live test sets up a real AF_XDP socket when the host allows.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Interop;
using Gvx.Xdp;
using XdpPkg = Gvx.Xdp.Xdp;

namespace Gvx.Tests;

public class XdpGoldenTests
{
    [Fact]
    public void PinPaths()
    {
        foreach (string line in Golden.Lines("xdp", "pin.txt"))
        {
            string n = GoTokens.Split(line)[0];
            string got = string.Join(' ', new[]
            {
                n, XdpPkg.RedirectPinDir(n), XdpPkg.RedirectMapPath(n), XdpPkg.RedirectProgramPath(n), XdpPkg.RedirectLinkPath(n),
                XdpPkg.TunnelPinDir(n), XdpPkg.TunnelHostMapPath(n), XdpPkg.TunnelHostProgramPath(n), XdpPkg.TunnelHostLinkPath(n),
                XdpPkg.TunnelVethMapPath(n), XdpPkg.TunnelVethProgramPath(n), XdpPkg.TunnelVethLinkPath(n),
            }.Select(GoText.Quote));
            Assert.Equal(line, got);
        }
    }

    /// <summary>One ring's pinned memory and field offsets, as the oracle lays it out.</summary>
    private sealed class Ring
    {
        public readonly byte[] Mem;
        public readonly int Prod;
        public readonly int Cons;
        public readonly int Flags;
        public readonly int DescSize;
        public const int Desc = 64;

        public Ring(string spec, int n, int descSize)
        {
            int[] p = spec.Split('.').Select(int.Parse).ToArray();
            (Prod, Cons, Flags) = (p[0], p[1], p[2]);
            DescSize = descSize;
            Mem = GC.AllocateArray<byte>(Desc + n * descSize, pinned: true);
        }

        public nint Addr => Marshal.UnsafeAddrOfPinnedArrayElement(Mem, 0);

        public ulong Len => (ulong)Mem.Length;

        public XDPRingOffset Off => new() { Producer = (ulong)Prod, Consumer = (ulong)Cons, Flags = (ulong)Flags, Desc = Desc };

        public uint Word(int off) => BinaryPrimitives.ReadUInt32LittleEndian(Mem.AsSpan(off));

        public void SetWord(int off, uint v) => BinaryPrimitives.WriteUInt32LittleEndian(Mem.AsSpan(off), v);

        public ulong U64(uint i, uint mask) => BinaryPrimitives.ReadUInt64LittleEndian(Mem.AsSpan(Desc + (int)(i & mask) * DescSize));

        public void SetU64(uint i, uint mask, ulong v) => BinaryPrimitives.WriteUInt64LittleEndian(Mem.AsSpan(Desc + (int)(i & mask) * DescSize), v);

        public void SetDesc(uint i, uint mask, ulong addr, uint l)
        {
            Span<byte> d = Mem.AsSpan(Desc + (int)(i & mask) * DescSize);
            BinaryPrimitives.WriteUInt64LittleEndian(d, addr);
            BinaryPrimitives.WriteUInt32LittleEndian(d[8..], l);
            BinaryPrimitives.WriteUInt32LittleEndian(d[12..], 0);
        }
    }

    private static ulong Fnv(ulong h, ReadOnlySpan<byte> b)
    {
        foreach (byte c in b)
        {
            h ^= c;
            h *= 1099511628211;
        }
        return h;
    }

    private static string Try(Func<string> f)
    {
        try
        {
            return f();
        }
        catch (Exception e) when (e is IndexOutOfRangeException or InvalidOperationException)
        {
            return "panic";
        }
    }

    [Fact]
    public void RingsGolden()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "AF_XDP is Linux only");
        string[] lines = Golden.Lines("xdp", "rings.txt");
        int i = 0;
        int runs = 0;
        while (i < lines.Length)
        {
            string[] head = lines[i++].Split(' ');
            Assert.Equal("run", head[0]);
            uint nframes = uint.Parse(head[1]);
            uint frameSize = uint.Parse(head[2]);
            uint ndesc = uint.Parse(head[3]);
            uint rxBase = uint.Parse(head[4]);
            uint cqBase = uint.Parse(head[5]);
            var fr = new Ring(head[6], (int)ndesc, 8);
            var rx = new Ring(head[7], (int)ndesc, 16);
            var tx = new Ring(head[8], (int)ndesc, 16);
            var cr = new Ring(head[9], (int)ndesc, 8);
            Ring[] rings = [fr, rx, tx, cr];
            rx.SetWord(rx.Prod, rxBase);
            rx.SetWord(rx.Cons, rxBase);
            cr.SetWord(cr.Prod, cqBase);
            cr.SetWord(cr.Cons, cqBase);
            byte[] umemMem = GC.AllocateArray<byte>((int)(nframes * frameSize), pinned: true);
            uint sockfd = uint.MaxValue;
            var cb = new ControlBlock
            {
                UMEM = new Umem(Marshal.UnsafeAddrOfPinnedArrayElement(umemMem, 0), (ulong)umemMem.Length, sockfd, nframes, frameSize),
            };
            cb.Fill.Init(fr.Addr, fr.Len, fr.Off, ndesc);
            cb.Completion.Init(cr.Addr, cr.Len, cr.Off, ndesc);
            cb.RX.Init(rx.Addr, rx.Len, rx.Off, ndesc);
            cb.TX.Init(sockfd, tx.Addr, tx.Len, tx.Off, ndesc);
            uint mask = ndesc - 1;
            byte seq = (byte)runs;

            string State()
            {
                ulong h = 14695981039346656037;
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

            while (lines[i] != "end")
            {
                string want = lines[i++];
                string[] f = want[..want.IndexOf(" =>", StringComparison.Ordinal)].Split(' ');
                string res;
                switch (f[0])
                {
                    case "fillall":
                        cb.UMEM.Lock();
                        cb.Fill.FillAll(cb.UMEM);
                        cb.UMEM.Unlock();
                        res = "ok";
                        break;
                    case "fnotify":
                        cb.Fill.Notify();
                        res = "ok";
                        break;
                    case "fset":
                        cb.Fill.Set(uint.Parse(f[1]), ulong.Parse(f[2]));
                        res = "ok";
                        break;
                    case "krx":
                    {
                        int moved = 0;
                        foreach (string p in f[1].Split(','))
                        {
                            string[] ol = p.Split('.');
                            ulong off = ulong.Parse(ol[0]);
                            uint l = uint.Parse(ol[1]);
                            uint fp = fr.Word(fr.Prod), fc = fr.Word(fr.Cons);
                            uint rp = rx.Word(rx.Prod), rc = rx.Word(rx.Cons);
                            if (fp == fc || rp - rc >= ndesc)
                            {
                                break;
                            }
                            ulong addr = fr.U64(fc, mask) & ~((ulong)frameSize - 1);
                            for (ulong b = 0; b < l; b++)
                            {
                                seq++;
                                ulong a = addr + off + b;
                                if (a < (ulong)umemMem.Length)
                                {
                                    umemMem[a] = seq;
                                }
                            }
                            rx.SetDesc(rp, mask, addr + off, l);
                            fr.SetWord(fr.Cons, fc + 1);
                            rx.SetWord(rx.Prod, rp + 1);
                            moved++;
                        }
                        res = moved.ToString();
                        break;
                    }
                    case "rxpeek":
                    {
                        uint n = cb.RX.Peek(out uint idx);
                        res = $"{n} {idx}";
                        break;
                    }
                    case "rxget":
                    {
                        XDPDesc d = cb.RX.Get(uint.Parse(f[1]));
                        res = $"{d.Addr} {d.Len} {d.Options}";
                        break;
                    }
                    case "rxrelease":
                        cb.RX.Release(uint.Parse(f[1]));
                        res = "ok";
                        break;
                    case "umemget":
                    {
                        var d = new XDPDesc(ulong.Parse(f[1]), uint.Parse(f[2]));
                        res = Try(() =>
                        {
                            Span<byte> b = cb.UMEM.Get(d);
                            return $"{b.Length} {Fnv(14695981039346656037, b):x16}";
                        });
                        break;
                    }
                    case "txreserve":
                    {
                        cb.UMEM.Lock();
                        uint got = cb.TX.Reserve(cb.UMEM, uint.Parse(f[1]), out uint idx);
                        cb.UMEM.Unlock();
                        res = $"{got} {idx}";
                        break;
                    }
                    case "txset":
                        cb.TX.Set(uint.Parse(f[1]), new XDPDesc(ulong.Parse(f[2]), uint.Parse(f[3]), uint.Parse(f[4])));
                        res = "ok";
                        break;
                    case "txnotify":
                        cb.TX.Notify();
                        res = "ok";
                        break;
                    case "ktx":
                    {
                        int n = int.Parse(f[1]);
                        int moved = 0;
                        for (int j = 0; j < n; j++)
                        {
                            uint tp = tx.Word(tx.Prod), tc = tx.Word(tx.Cons);
                            uint cp = cr.Word(cr.Prod), cc = cr.Word(cr.Cons);
                            if (tp == tc || cp - cc >= ndesc)
                            {
                                break;
                            }
                            cr.SetU64(cp, mask, tx.U64(tc, mask));
                            tx.SetWord(tx.Cons, tc + 1);
                            cr.SetWord(cr.Prod, cp + 1);
                            moved++;
                        }
                        res = moved.ToString();
                        break;
                    }
                    case "cqpeek":
                    {
                        uint n = cb.Completion.Peek(out uint idx);
                        res = $"{n} {idx}";
                        break;
                    }
                    case "cqget":
                        res = cb.Completion.Get(uint.Parse(f[1])).ToString();
                        break;
                    case "cqrelease":
                        cb.Completion.Release(uint.Parse(f[1]));
                        res = "ok";
                        break;
                    case "cqfreeall":
                        res = Try(() =>
                        {
                            cb.UMEM.Lock();
                            try
                            {
                                cb.Completion.FreeAll(cb.UMEM);
                            }
                            finally
                            {
                                cb.UMEM.Unlock();
                            }
                            return "ok";
                        });
                        break;
                    case "alloc":
                        res = f.Length > 1 ? "ok" : Try(() => cb.UMEM.AllocFrame().ToString());
                        break;
                    case "free":
                    {
                        ulong a = ulong.Parse(f[1]);
                        res = Try(() =>
                        {
                            cb.UMEM.FreeFrame(a);
                            return "ok";
                        });
                        break;
                    }
                    case "kflags":
                    {
                        Ring q = rings[int.Parse(f[1])];
                        q.SetWord(q.Flags, uint.Parse(f[2]));
                        res = "ok";
                        break;
                    }
                    default:
                        throw new InvalidDataException(want);
                }
                Assert.Equal(want, $"{string.Join(' ', f)} => {res} | {State()}");
            }
            i++;
            runs++;
        }
        Assert.Equal(40, runs);
    }

    [Fact]
    public void RingOpsDoNotAllocate()
    {
        const uint N = 64;
        byte[] fr = GC.AllocateArray<byte>(64 + (int)N * 8, pinned: true);
        byte[] rx = GC.AllocateArray<byte>(64 + (int)N * 16, pinned: true);
        byte[] umem = GC.AllocateArray<byte>(128 * 2048, pinned: true);
        nint A(byte[] b) => Marshal.UnsafeAddrOfPinnedArrayElement(b, 0);
        var off = new XDPRingOffset { Producer = 0, Consumer = 4, Flags = 8, Desc = 64 };
        var cb = new ControlBlock { UMEM = new Umem(A(umem), (ulong)umem.Length, 0, 128, 2048) };
        cb.Fill.Init(A(fr), (ulong)fr.Length, off, N);
        cb.RX.Init(A(rx), (ulong)rx.Length, off, N);
        long allocated = Alloc.Min(() =>
        {
            for (int k = 0; k < 1000; k++)
            {
                cb.UMEM.Lock();
                cb.Fill.FillAll(cb.UMEM);
                cb.UMEM.Unlock();
                // Kernel: consume one fill entry and hand it back as a packet.
                uint fc = BinaryPrimitives.ReadUInt32LittleEndian(fr.AsSpan(4));
                ulong addr = BinaryPrimitives.ReadUInt64LittleEndian(fr.AsSpan(64 + (int)(fc & (N - 1)) * 8));
                BinaryPrimitives.WriteUInt32LittleEndian(fr.AsSpan(4), fc + 1);
                uint rp = BinaryPrimitives.ReadUInt32LittleEndian(rx);
                BinaryPrimitives.WriteUInt64LittleEndian(rx.AsSpan(64 + (int)(rp & (N - 1)) * 16), addr);
                BinaryPrimitives.WriteUInt32LittleEndian(rx.AsSpan(72 + (int)(rp & (N - 1)) * 16), 60);
                BinaryPrimitives.WriteUInt32LittleEndian(rx, rp + 1);
                uint n = cb.RX.Peek(out uint idx);
                cb.UMEM.Lock();
                for (uint j = 0; j < n; j++)
                {
                    XDPDesc d = cb.RX.Get(idx + j);
                    _ = cb.UMEM.Get(d);
                    cb.UMEM.FreeFrame(d.Addr);
                }
                cb.UMEM.Unlock();
                cb.RX.Release(n);
            }
        });
        Assert.Equal(0, allocated);
    }

    [Fact]
    public void LiveSocket()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "AF_XDP is Linux only");
        int fd = Posix.Socket(XdpConsts.AF_XDP, 3, 0);
        Assert.SkipWhen(fd < 0, $"AF_XDP sockets need CAP_NET_RAW and kernel support (socket: errno {-fd})");
        try
        {
            ControlBlock cb;
            try
            {
                cb = XdpPkg.NewFromSocket(fd, 0, 0, new Opts { NFrames = 64, FrameSize = 2048, NDescriptors = 32 });
            }
            catch (IOException e) when (e.Message.Contains("UMEM", StringComparison.Ordinal) || e.Message.Contains("mmap", StringComparison.Ordinal))
            {
                Assert.Skip($"AF_XDP setup is not permitted here: {e.Message}");
                return;
            }
            cb.UMEM.Lock();
            cb.Fill.FillAll(cb.UMEM);
            Assert.Equal(32u, cb.UMEM._nFreeFrames);
            uint got = cb.TX.Reserve(cb.UMEM, 4, out uint idx);
            Assert.Equal(4u, got);
            Assert.Equal(0u, idx);
            cb.UMEM.Unlock();
            Assert.Throws<IOException>(() => XdpPkg.NewFromSocket(fd, 0, 0, new Opts { NFrames = 1, FrameSize = 1000, NDescriptors = 2 }));
            var e2 = Assert.Throws<IOException>(() => XdpPkg.NewFromSocket(fd, 0, 0, new Opts { NFrames = 1, FrameSize = 2048, NDescriptors = 3 }));
            Assert.Equal("invalid number of descriptors 3: must be a power of 2", e2.Message);
        }
        finally
        {
            Posix.Close(fd);
        }
    }
}
