using System.Globalization;
using System.Security.Cryptography;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Hostfd;
using Microsoft.Win32.SafeHandles;
using HF = Gvx.Sentry.Hostfd.Hostfd;

namespace Gvx.Tests;

/// <summary>Replays pkg/sentry/hostfd vectors from tests/golden/hostfd.</summary>
public sealed class HostfdGoldenTests
{
    private const int BufSize = 2048;

    private static string Err(Errno e) => e switch
    {
        Errno.NOERRNO => "nil",
        GoErr.EOF => "EOF",
        _ => ((int)e).ToString(CultureInfo.InvariantCulture),
    };

    private static Block[] Blocks(byte[]? array, nint addr, string spec)
    {
        Block Make(int off, int n) => array is not null ? Block.FromSafeSlice(array, off, n) : Block.FromSafePointer(addr + off, n);
        if (spec.StartsWith('x'))
        {
            int k = int.Parse(spec.AsSpan(1), CultureInfo.InvariantCulture);
            var blocks = new Block[k];
            for (int i = 0; i < k; i++)
            {
                blocks[i] = Make(i, 1);
            }
            return blocks;
        }
        if (spec.Length == 0)
        {
            return [];
        }
        string[] parts = spec.Split(',');
        var r = new Block[parts.Length];
        for (int i = 0; i < parts.Length; i++)
        {
            string[] p = parts[i].Split(':');
            r[i] = Make(int.Parse(p[0], CultureInfo.InvariantCulture), int.Parse(p[1], CultureInfo.InvariantCulture));
        }
        return r;
    }

    private static SafeFileHandle NewFile(string dir)
    {
        string path = Path.Combine(dir, "data");
        var init = new byte[4096];
        for (int i = 0; i < init.Length; i++)
        {
            init[i] = (byte)(i * 31 + 7);
        }
        File.WriteAllBytes(path, init);
        return File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void MatchesGoVectors(bool pointerBlocks)
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "golden data comes from Linux preadv2(2)");
        string dir = Directory.CreateTempSubdirectory("gvx-hostfd-").FullName;
        using HostBuffer hb = HostBuffer.Allocate(BufSize);
        byte[] array = new byte[BufSize];
        try
        {
            using SafeFileHandle h = NewFile(dir);
            int fd = (int)h.DangerousGetHandle();
            string path = Path.Combine(dir, "data");
            Span<byte> buf = pointerBlocks ? hb.Span(0, BufSize) : array;
            int count = 0;
            foreach (string line in Golden.Lines("hostfd", "vectors.txt"))
            {
                string[] f = line.Split(' ');
                string got;
                if (f[0] == "const")
                {
                    long v = f[1] == "MaxReadWriteIov" ? HF.MaxReadWriteIov : HF.MaxSendRecvMsgIov;
                    got = $"const {f[1]} {v}";
                }
                else if (f[0] == "bad")
                {
                    Block a = pointerBlocks ? Block.FromSafePointer(hb.Address, 8) : Block.FromSafeSlice(array, 0, 8);
                    Block c = pointerBlocks ? Block.FromSafePointer(hb.Address + 16, 8) : Block.FromSafeSlice(array, 16, 8);
                    BlockSeq bs = f[2] == "one" ? BlockSeq.Of(a) : BlockSeq.FromSlice([a, c]);
                    ulong n;
                    Errno e = f[1] == "rd" ? HF.Preadv2(-1, bs, 0, 0, out n) : HF.Pwritev2(-1, bs, -1, 0, out n);
                    got = $"bad {f[1]} {f[2]} {n} {Err(e)}";
                }
                else
                {
                    string op = f[0];
                    uint flags = uint.Parse(f[1], CultureInfo.InvariantCulture);
                    long off = long.Parse(f[2], CultureInfo.InvariantCulture);
                    long seek = long.Parse(f[3], CultureInfo.InvariantCulture);
                    if (seek != -1)
                    {
                        Assert.Equal(seek, Posix.Lseek(fd, seek, 0));
                    }
                    bool read = op is "rd" or "rf";
                    for (int j = 0; j < BufSize; j++)
                    {
                        buf[j] = read ? (byte)0xcc : (byte)(j * 7 + 1);
                    }
                    var bs = BlockSeq.FromSlice(Blocks(pointerBlocks ? null : array, hb.Address, f[4]));
                    ulong n;
                    Errno e;
                    switch (op)
                    {
                        case "rd":
                            e = HF.Preadv2(fd, bs, off, flags, out n);
                            break;
                        case "wr":
                            e = HF.Pwritev2(fd, bs, off, flags, out n);
                            break;
                        case "rf":
                        {
                            ReadWriterAt rw = HF.GetReadWriterAt(fd, off, flags);
                            e = SafememIO.ReadFullToBlocks(ref rw, bs, out n);
                            break;
                        }
                        default:
                        {
                            ReadWriterAt rw = HF.GetReadWriterAt(fd, off, flags);
                            e = SafememIO.WriteFullFromBlocks(ref rw, bs, out n);
                            break;
                        }
                    }
                    long pos = Posix.Lseek(fd, 0, 1);
                    string hash;
                    if (read)
                    {
                        hash = Convert.ToHexStringLower(SHA256.HashData(buf));
                    }
                    else
                    {
                        byte[] content = ReadAll(path);
                        hash = $"{content.Length}:{Convert.ToHexStringLower(SHA256.HashData(content))}";
                    }
                    got = $"{op} {flags} {off} {seek} {f[4]} {n} {Err(e)} {pos} {hash}";
                }
                Assert.Equal(line, got);
                count++;
            }
            Assert.True(count > 400, $"only {count} vectors");
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    private static byte[] ReadAll(string path)
    {
        using var s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        var ms = new MemoryStream();
        s.CopyTo(ms);
        return ms.ToArray();
    }

    [Fact]
    public void ReadWriterAtAdvancesItsOffset()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux host I/O");
        string dir = Directory.CreateTempSubdirectory("gvx-hostfd-").FullName;
        try
        {
            using SafeFileHandle h = NewFile(dir);
            int fd = (int)h.DangerousGetHandle();
            var buf = new byte[100];
            ReadWriterAt rw = HF.GetReadWriterAt(fd, 10, 0);
            Assert.Equal(Errno.NOERRNO, rw.ReadToBlocks(BlockSeq.Of(Block.FromSafeSlice(buf)), out ulong n));
            Assert.Equal(100UL, n);
            Assert.Equal(110, rw.Offset);
            Assert.Equal(unchecked((byte)(10 * 31 + 7)), buf[0]);
            ReadWriterAt cur = HF.GetReadWriterAt(fd, -1, 0);
            Assert.Equal(Errno.NOERRNO, cur.ReadToBlocks(BlockSeq.Of(Block.FromSafeSlice(buf)), out _));
            Assert.Equal(-1, cur.Offset);
            Assert.Equal(Errno.NOERRNO, rw.ReadToBlocks(default, out n));
            Assert.Equal(0UL, n);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux host I/O");
        string dir = Directory.CreateTempSubdirectory("gvx-hostfd-").FullName;
        try
        {
            using SafeFileHandle h = NewFile(dir);
            int fd = (int)h.DangerousGetHandle();
            byte[] buf = new byte[4096];
            var one = BlockSeq.Of(Block.FromSafeSlice(buf, 0, 512));
            var several = BlockSeq.FromSlice([Block.FromSafeSlice(buf, 0, 512), Block.FromSafeSlice(buf, 1024, 512), Block.FromSafeSlice(buf, 2048, 512)]);
            var many = new Block[40];
            for (int i = 0; i < many.Length; i++)
            {
                many[i] = Block.FromSafeSlice(buf, i * 64, 32);
            }
            var manySeq = BlockSeq.FromSlice(many);
            long bytes = Alloc.Min(() =>
            {
                for (int i = 0; i < 50; i++)
                {
                    HF.Preadv2(fd, one, 0, 0, out _);
                    HF.Pwritev2(fd, one, 512, 0, out _);
                    HF.Preadv2(fd, several, 0, 0, out _);
                    HF.Pwritev2(fd, several, 0, 0, out _);
                    HF.Preadv2(fd, manySeq, 0, 0, out _);
                    ReadWriterAt rw = HF.GetReadWriterAt(fd, 0, 0);
                    SafememIO.ReadFullToBlocks(ref rw, several, out _);
                }
            });
            Assert.Equal(0, bytes);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}
