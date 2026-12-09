// Replays tests/golden/safecopyfault (oracle/golden_safecopyfault.go): copies
// and atomics that fault with SIGBUS on a truncated memfd mapping and with
// SIGSEGV on a PROT_NONE page, through Gvx.Safecopy (pkg/safecopy) and
// Gvx.Safemem (pkg/safemem). The routines are Gvx.Interop.SafecopyHost.

using System.Globalization;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safecopy;
using Gvx.Safemem;
using SC = Gvx.Safecopy.Safecopy;

namespace Gvx.Tests;

public sealed class SafecopyFaultGoldenTests
{
    private const int Page = 4096;
    private const int TruncLen = 4 * Page, TruncEOF = 5000, NoneLen = 3 * Page, HeapLen = 4 * Page;
    private const int ProtRead = 1, ProtWrite = 2, MapShared = 1, MapPrivate = 2, MapAnonymous = 0x20;

    // A static array: a span over int constants allocates when tiered
    // compilation is off (CLAUDE.md section 4).
    private static readonly int[] s_lens = [1, 17, 300, 4096, 64 << 10];

    private const ulong FnvBasis = 14695981039346656037UL;

    private static ulong Fnv(ulong h, ReadOnlySpan<byte> p)
    {
        foreach (byte c in p)
        {
            h ^= c;
            h *= 1099511628211UL;
        }
        return h;
    }

    private static string Hash(ReadOnlySpan<byte> p) => Fnv(FnvBasis, p).ToString("x16", CultureInfo.InvariantCulture);

    private static string Err(GoError? e, nint b) => e switch
    {
        null => "nil",
        SegvError s => $"segv:{(long)s.Addr - b}",
        BusError s => $"bus:{(long)s.Addr - b}",
        _ => "other:" + e.Message,
    };

    private static string Kind(Errno e) => e switch
    {
        Errno.NOERRNO => "nil",
        GoErr.SafecopySegv => "segv",
        GoErr.SafecopyBus => "bus",
        _ => "other:" + e.Message(),
    };

    private sealed class Region(string name, nint mem, int len, (int Start, int End)[] readable, Action reset)
    {
        public readonly string Name = name;
        public readonly nint Mem = mem;
        public readonly int Len = len;
        public readonly Action Reset = reset;

        public string Hash()
        {
            ulong h = FnvBasis;
            foreach ((int start, int end) in readable)
            {
                h = Fnv(h, HostMemory.Span(Mem + start, end - start));
            }
            return h.ToString("x16", CultureInfo.InvariantCulture);
        }
    }

    [Fact]
    public void MatchesGoFaults()
    {
        Assert.SkipUnless(SafecopyHost.Enabled && Environment.SystemPageSize == Page, "fault recovery is installed on linux/amd64 with 4 KiB pages");
        int fd = Posix.MemfdCreate("safecopyfault\0"u8, 0);
        Assert.True(fd >= 0);
        long t = Posix.Mmap(0, TruncLen, ProtRead | ProtWrite, MapShared, fd, 0);
        long nm = Posix.Mmap(0, NoneLen, ProtRead | ProtWrite, MapPrivate | MapAnonymous, -1, 0);
        Assert.True(t > 0 && nm > 0);
        try
        {
            byte[] pattern = new byte[TruncLen];
            for (int i = 0; i < pattern.Length; i++)
            {
                pattern[i] = (byte)(i * 7 + 3);
            }
            var trunc = new Region("trunc", (nint)t, TruncLen, [(0, 2 * Page)], () =>
            {
                Assert.Equal(0, Posix.Ftruncate(fd, TruncLen));
                Assert.Equal(TruncLen, Posix.Pwrite(fd, pattern, 0));
                Assert.Equal(0, Posix.Ftruncate(fd, TruncEOF));
            });
            var none = new Region("none", (nint)nm, NoneLen, [(0, Page), (2 * Page, 3 * Page)], () =>
            {
                Assert.Equal(0, Posix.Mprotect((nint)nm + Page, Page, ProtRead | ProtWrite));
                pattern.AsSpan(0, NoneLen).CopyTo(HostMemory.Span((nint)nm, NoneLen));
                Assert.Equal(0, Posix.Mprotect((nint)nm + Page, Page, 0));
            });
            byte[] heap = GC.AllocateArray<byte>(HeapLen, pinned: true);
            int count = 0;
            foreach (string line in Golden.Lines("safecopyfault", "vectors.txt"))
            {
                string[] f = line.Split(' ');
                Region r = f[1] == "trunc" ? trunc : none;
                string got;
                switch (f[0])
                {
                    case "in" or "out" or "cpin" or "cpout" or "zr":
                    {
                        int off = int.Parse(f[2], CultureInfo.InvariantCulture), n = int.Parse(f[3], CultureInfo.InvariantCulture);
                        r.Reset();
                        heap.AsSpan().Fill(0xee);
                        nint rp = r.Mem + off;
                        GoError? e;
                        ulong done;
                        switch (f[0])
                        {
                            case "in":
                                e = SC.CopyIn(heap.AsSpan(0, n), rp, out int di);
                                done = (ulong)di;
                                break;
                            case "out":
                                e = SC.CopyOut(rp, heap.AsSpan(0, n), out int dout);
                                done = (ulong)dout;
                                break;
                            case "cpin":
                                e = CopyPinned(heap, rp, n, toHeap: true, out done);
                                break;
                            case "cpout":
                                e = CopyPinned(heap, rp, n, toHeap: false, out done);
                                break;
                            default:
                                e = SC.ZeroOut(rp, (ulong)n, out done);
                                break;
                        }
                        got = $"{f[0]} {r.Name} {off} {n} {done} {Err(e, r.Mem)} {Hash(heap)} {r.Hash()}";
                        break;
                    }
                    case "seq":
                    {
                        int off = int.Parse(f[2], CultureInfo.InvariantCulture), n = int.Parse(f[3], CultureInfo.InvariantCulture);
                        int b = r == trunc ? 2 * Page : Page;
                        r.Reset();
                        heap.AsSpan().Fill(0xee);
                        Block first = Block.FromUnsafePointer(r.Mem + off, b - off);
                        Block second = Block.FromUnsafePointer(r.Mem + b, off + n - b);
                        Errno e = BlockSeq.CopySeq(BlockSeq.Of(Block.FromSafeSlice(heap, 0, n)), BlockSeq.FromSlice([first, second]), out ulong done);
                        got = $"seq {r.Name} {off} {n} {done} {Kind(e)} {Hash(heap)}";
                        break;
                    }
                    default:
                    {
                        int off = int.Parse(f[2], CultureInfo.InvariantCulture);
                        r.Reset();
                        nint p = r.Mem + off;
                        ulong res;
                        GoError? e;
                        switch (f[0])
                        {
                            case "sw32":
                                e = SC.SwapUint32(p, 0x11223344, out uint o32);
                                res = o32;
                                break;
                            case "sw64":
                                e = SC.SwapUint64(p, 0x1122334455667788, out res);
                                break;
                            case "cas32":
                            {
                                uint old = (uint)(byte)(off * 7 + 3) | (uint)(byte)(off * 7 + 10) << 8 | (uint)(byte)(off * 7 + 17) << 16 | (uint)(byte)(off * 7 + 24) << 24;
                                e = SC.CompareAndSwapUint32(p, old, 0xa5a5a5a5, out uint prev);
                                res = prev;
                                break;
                            }
                            default:
                                e = SC.LoadUint32(p, out uint v);
                                res = v;
                                break;
                        }
                        if (e is not null)
                        {
                            res = 0;
                        }
                        got = $"{f[0]} {r.Name} {off} {res} {Err(e, r.Mem)} {r.Hash()}";
                        break;
                    }
                }
                Assert.Equal(line, got);
                count++;
            }
            Assert.True(count > 200, $"only {count} vectors");
        }
        finally
        {
            Posix.Munmap((nint)t, TruncLen);
            Posix.Munmap((nint)nm, NoneLen);
            Posix.Close(fd);
        }
    }

    [Fact]
    public void CopiesDoNotAllocate()
    {
        Assert.SkipUnless(SafecopyHost.Enabled, "fault recovery is installed on linux/amd64");
        const int n = 64 << 10;
        long src = Posix.Mmap(0, n, ProtRead | ProtWrite, MapPrivate | MapAnonymous, -1, 0);
        long dst = Posix.Mmap(0, n, ProtRead | ProtWrite, MapPrivate | MapAnonymous, -1, 0);
        Assert.True(src > 0 && dst > 0);
        try
        {
            byte[] heap = new byte[n];
            Block[] blocks = [Block.FromUnsafePointer((nint)src, 4096), Block.FromUnsafePointer((nint)src + 4096, n - 4096)];
            BlockSeq seq = BlockSeq.FromSlice(blocks);
            BlockSeq heapSeq = BlockSeq.Of(Block.FromSafeSlice(heap));
            ulong total = 0;
            long allocated = Alloc.Min(() =>
            {
                foreach (int len in s_lens)
                {
                    SC.CopyIn(heap.AsSpan(0, len), (nint)src, out int a);
                    SC.CopyOut((nint)dst, heap.AsSpan(0, len), out int b);
                    SC.Copy((nint)dst, (nint)src, (ulong)len, out ulong c);
                    SC.ZeroOut((nint)dst, (ulong)len, out ulong d);
                    total += (ulong)(a + b) + c + d;
                }
                BlockSeq.CopySeq(heapSeq, seq, out ulong e);
                BlockSeq.ZeroSeq(seq, out ulong z);
                Block.SwapUint32(blocks[0], 1, out uint o);
                Block.LoadUint32(blocks[0], out uint v);
                total += e + z + o + v;
            });
            Assert.True(allocated == 0, $"allocated {allocated} bytes");
            Assert.True(total > 0);
        }
        finally
        {
            Posix.Munmap((nint)src, n);
            Posix.Munmap((nint)dst, n);
        }
    }

    // safecopy.Copy between the pinned heap buffer and the region.
    private static GoError? CopyPinned(byte[] heap, nint region, int n, bool toHeap, out ulong done)
    {
        nint h = System.Runtime.InteropServices.Marshal.UnsafeAddrOfPinnedArrayElement(heap, 0);
        return toHeap ? SC.Copy(h, region, (ulong)n, out done) : SC.Copy(region, h, (ulong)n, out done);
    }
}
