using Gvx.Errors;
using Gvx.Safemem;

namespace Gvx.Tests;

/// <summary>Replays pkg/safemem vectors from tests/golden/safemem.</summary>
public sealed class SafememGoldenTests
{
    private const int Size = 256;

    private static Block[] Blocks(byte[] buf, string spec)
    {
        if (spec == "-")
        {
            return [];
        }
        string[] parts = spec.Split(',');
        var blocks = new Block[parts.Length];
        for (int i = 0; i < parts.Length; i++)
        {
            string[] p = parts[i].Split(':');
            int off = int.Parse(p[0]), n = int.Parse(p[1]);
            blocks[i] = p[2] == "u" ? Block.FromUnsafeSlice(buf, off, n) : Block.FromSafeSlice(buf, off, n);
        }
        return blocks;
    }

    private static string State(BlockSeq bs)
    {
        var parts = new List<string>();
        foreach (Block b in bs)
        {
            parts.Add($"{b.Start}+{b.Len}{(b.NeedSafecopy ? "*" : "")}");
        }
        return $"{bs.NumBlocks()}/{bs.NumBytes}/[{string.Join(',', parts)}]";
    }

    private static string Err(Errno e) => e == Errno.NOERRNO ? "nil" : e.Message().Replace(' ', '_');

    [Fact]
    public void MatchesGoVectors()
    {
        int count = 0;
        foreach (string line in Golden.Lines("safemem", "vectors.txt"))
        {
            string[] f = line.Split(' ');
            string got;
            switch (f[0])
            {
                case "bs":
                {
                    var buf = new byte[Size];
                    var bs = BlockSeq.FromSlice(Blocks(buf, f[1]));
                    got = $"bs {f[1]} {State(bs)}";
                    for (int i = 3; i < f.Length; i++)
                    {
                        string op = f[i][..f[i].IndexOf('=')];
                        ulong n = ulong.Parse(op[1..]);
                        bs = op[0] == 'd' ? bs.DropFirst64(n) : bs.TakeFirst64(n);
                        got += $" {op}={State(bs)}";
                    }
                    break;
                }
                case "cp" or "cu" or "rd" or "wr":
                {
                    byte[] src = new byte[Size], dst = new byte[Size];
                    for (int j = 0; j < Size; j++) src[j] = (byte)(j * 7 + 1);
                    var dseq = BlockSeq.FromSlice(Blocks(dst, f[1]));
                    var sseq = BlockSeq.FromSlice(Blocks(src, f[2]));
                    ulong n;
                    Errno e;
                    string rest = "-";
                    switch (f[0])
                    {
                        case "cp":
                            e = BlockSeq.CopySeq(dseq, sseq, out n);
                            break;
                        case "cu":
                            e = BlockSeq.CopySeqToUnsafe(dseq, sseq, out n);
                            break;
                        case "rd":
                        {
                            var rd = new BlockSeqReader(sseq);
                            e = rd.ReadToBlocks(dseq, out n);
                            rest = State(rd.Blocks);
                            break;
                        }
                        default:
                        {
                            var wr = new BlockSeqWriter(dseq);
                            e = wr.WriteFromBlocks(sseq, out n);
                            rest = State(wr.Blocks);
                            break;
                        }
                    }
                    got = $"{f[0]} {f[1]} {f[2]} {n} {Err(e)} {rest} {Convert.ToHexStringLower(dst)}";
                    break;
                }
                case "zr":
                {
                    var buf = new byte[Size];
                    buf.AsSpan().Fill(0xff);
                    var e = BlockSeq.ZeroSeq(BlockSeq.FromSlice(Blocks(buf, f[1])), out ulong n);
                    got = $"zr {f[1]} {n} {Err(e)} {Convert.ToHexStringLower(buf)}";
                    break;
                }
                default:
                    throw new InvalidDataException(line);
            }
            Assert.Equal(line, got);
            count++;
        }
        Assert.Equal(500, count);
    }

    [Fact]
    public void AtomicsMatchGoSemantics()
    {
        var buf = new byte[16];
        var b = Block.FromUnsafeSlice(buf, 8, 8);
        Assert.Equal(Errno.NOERRNO, Block.SwapUint64(b, 0x1122334455667788, out ulong old));
        Assert.Equal(0UL, old);
        Assert.Equal(Errno.NOERRNO, Block.CompareAndSwapUint32(b, 0x55667788, 7, out uint prev));
        Assert.Equal(0x55667788u, prev);
        Assert.Equal(Errno.NOERRNO, Block.LoadUint32(b, out uint v));
        Assert.Equal(7u, v);
        Assert.Equal(Errno.EFAULT, Block.SwapUint32(Block.FromSafeSlice(buf, 1, 4), 1, out _));
        Assert.Throws<ArgumentException>(() => Block.LoadUint32(Block.FromSafeSlice(buf, 0, 3), out _));
    }

    [Fact]
    public void SeqWalksDoNotAllocate()
    {
        var buf = new byte[256];
        Block[] blocks = [Block.FromSafeSlice(buf, 0, 10), Block.FromSafeSlice(buf, 20, 30), Block.FromUnsafeSlice(buf, 100, 50)];
        var seq = BlockSeq.FromSlice(blocks);
        var dst = BlockSeq.Of(Block.FromSafeSlice(new byte[90]));
        BlockSeq.CopySeq(dst, seq, out _);
        long before = GC.GetAllocatedBytesForCurrentThread();
        ulong total = 0;
        for (int i = 0; i < 1000; i++)
        {
            BlockSeq.CopySeq(dst, seq.DropFirst64(5), out ulong n);
            total += n;
            foreach (Block blk in seq)
            {
                total += (ulong)blk.Len;
            }
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.True(allocated == 0, $"allocated {allocated} bytes");
        Assert.True(total > 0);
    }

    [Fact]
    public void CopyBytesMatchesCopyTo()
    {
        var rnd = new Random(7);
        byte[] src = new byte[20000];
        rnd.NextBytes(src);
        foreach (int len in new[] { 0, 1, 2047, 2048, 2049, 4095, 4096, 4097, 6000, 16383, 16384, 20000 })
        {
            byte[] want = new byte[len + 64];
            byte[] got = new byte[len + 64];
            rnd.NextBytes(want);
            want.AsSpan().CopyTo(got);
            src.AsSpan(0, len).CopyTo(want.AsSpan(32));
            Block.CopyBytes(src.AsSpan(0, len), got.AsSpan(32));
            Assert.Equal(want, got);
        }

        // Overlapping spans keep memmove semantics.
        byte[] a = new byte[12000];
        rnd.NextBytes(a);
        byte[] b = (byte[])a.Clone();
        a.AsSpan(0, 8000).CopyTo(a.AsSpan(100));
        Block.CopyBytes(b.AsSpan(0, 8000), b.AsSpan(100));
        Assert.Equal(a, b);
    }
}
