using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Usermem;

namespace Gvx.Tests;

/// <summary>Replays pkg/usermem vectors (BytesIO) from tests/golden/usermem.</summary>
public sealed class UsermemGoldenTests
{
    private const int Size = 200;

    private static byte[] Fill()
    {
        var b = new byte[Size];
        for (int i = 0; i < Size; i++) b[i] = (byte)('a' + i % 26);
        return b;
    }

    private static string Err(Errno e) => e == Errno.NOERRNO ? "nil" : $"\"{e.Message()}\"";

    private static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    private static AddrRange[] Ranges(string s) =>
        [.. s.Split(',').Select(p => p.Split('-')).Select(p => new AddrRange(ulong.Parse(p[0]), ulong.Parse(p[1])))];

    [Fact]
    public void MatchesGoVectors()
    {
        var ctx = Context.Background();
        int count = 0;
        foreach (string line in Golden.Lines("usermem", "vectors.txt"))
        {
            string[] f = line.Split(' ');
            string got;
            switch (f[0])
            {
                case "str":
                {
                    byte[] buf = Convert.FromHexString(f[1]);
                    ulong addr = ulong.Parse(f[2]);
                    int maxlen = int.Parse(f[3]);
                    var e = UsermemFuncs.CopyStringIn(ctx, new BytesIO(buf), addr, maxlen, default, out ByteString s);
                    got = $"str {f[1]} {addr} {maxlen} {Hex(s)} {Err(e)}";
                    break;
                }
                case "vec":
                {
                    byte[] buf = Fill();
                    var ars = Ranges(f[2]);
                    var uio = new BytesIO(buf);
                    var seq = AddrRangeSeq.FromSlice(ars);
                    byte[] outb = new byte[int.Parse(f[3])];
                    for (int j = 0; j < outb.Length; j++) outb[j] = (byte)(j + 1);
                    long n;
                    Errno e;
                    switch (f[1])
                    {
                        case "out":
                            e = UsermemFuncs.CopyOutVec(ctx, uio, seq, outb, default, out int k1);
                            n = k1;
                            break;
                        case "in":
                            e = UsermemFuncs.CopyInVec(ctx, uio, seq, outb, default, out int k2);
                            n = k2;
                            break;
                        case "zero":
                            e = UsermemFuncs.ZeroOutVec(ctx, uio, seq, outb.Length, default, out n);
                            break;
                        case "from":
                            e = uio.CopyOutFrom(ctx, seq, new BlockSeqReader(BlockSeq.Of(Block.FromSafeSlice(outb))), default, out n);
                            break;
                        default:
                            e = uio.CopyInTo(ctx, seq, new BlockSeqWriter(BlockSeq.Of(Block.FromSafeSlice(outb))), default, out n);
                            break;
                    }
                    got = $"vec {f[1]} {f[2]} {outb.Length} {n} {Err(e)} {Hex(buf)} {Hex(outb)}";
                    break;
                }
                case "i32":
                {
                    byte[] buf = Convert.FromHexString(f[1]);
                    var dsts = new int[int.Parse(f[3])];
                    var e = UsermemFuncs.CopyInt32StringsInVec(ctx, new BytesIO(buf), AddrRangeSeq.FromSlice(Ranges(f[2])), dsts, default, out long n);
                    got = $"i32 {f[1]} {f[2]} {dsts.Length} {n} {Err(e)} [{string.Join(' ', dsts)}]";
                    break;
                }
                case "seq":
                {
                    byte[] buf = Fill();
                    var seq = new IOSequence(new BytesIO(buf), AddrRangeSeq.FromSlice(Ranges(f[2])), default);
                    byte[] chunk = new byte[int.Parse(f[3])];
                    int n;
                    Errno e;
                    if (f[1] == "rd")
                    {
                        e = seq.Reader(ctx).Read(chunk, out n);
                    }
                    else
                    {
                        chunk.AsSpan().Fill(0xee);
                        e = seq.Writer(ctx).Write(chunk, out n);
                    }
                    got = $"seq {f[1]} {f[2]} {chunk.Length} {n} {Err(e)} {Hex(buf)} {Hex(chunk)}";
                    break;
                }
                default:
                    throw new InvalidDataException(line);
            }
            Assert.Equal(line, got);
            count++;
        }
        Assert.Equal(350, count);
    }

    [Fact]
    public void AtomicsAndObjects()
    {
        var ctx = Context.Background();
        var io = new BytesIO(new byte[16]);
        Assert.Equal(Errno.NOERRNO, io.SwapUint32(ctx, 4, 9, default, out uint old));
        Assert.Equal(0u, old);
        Assert.Equal(Errno.NOERRNO, io.CompareAndSwapUint32(ctx, 4, 9, 10, default, out uint prev));
        Assert.Equal(9u, prev);
        Assert.Equal(Errno.NOERRNO, io.LoadUint32(ctx, 4, default, out uint v));
        Assert.Equal(10u, v);
        Assert.Equal(Errno.EFAULT, io.LoadUint32(ctx, 14, default, out _));

        var ts = new Gvx.Abi.Timespec { Sec = 3, Nsec = 4 };
        Assert.Equal(Errno.NOERRNO, UsermemFuncs.CopyObjectOut(ctx, io, 0, in ts, default, out int n));
        Assert.Equal(16, n);
        var back = default(Gvx.Abi.Timespec);
        Assert.Equal(Errno.NOERRNO, UsermemFuncs.CopyObjectIn(ctx, io, 0, ref back, default, out n));
        Assert.Equal(16, n);
        Assert.Equal(3, back.Sec);
        Assert.Equal(Errno.EFAULT, UsermemFuncs.CopyObjectIn(ctx, io, 8, ref back, default, out _));
    }

    [Fact]
    public void HotPathsAllocateOnlyTheResult()
    {
        var ctx = Context.Background();
        var buf = new byte[4096];
        "/usr/lib/x86_64-linux-gnu/libc.so.6\0"u8.CopyTo(buf.AsSpan(100));
        var io = new BytesIO(buf);
        var ars = AddrRangeSeq.FromSlice([new AddrRange(0, 256), new AddrRange(512, 1024), new AddrRange(2048, 4096)]);
        var src = new byte[2048];
        long vec = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                UsermemFuncs.CopyOutVec(ctx, io, ars, src, default, out _);
            }
        });
        Assert.Equal(0, vec);
        long str = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                UsermemFuncs.CopyStringIn(ctx, io, 100, 4096, default, out _);
            }
        });
        // One 35-byte array per call: 24 bytes of header plus the payload, rounded to 64.
        Assert.True(str <= 100 * 64, $"CopyStringIn allocated {str} bytes for 100 calls");
    }
}
