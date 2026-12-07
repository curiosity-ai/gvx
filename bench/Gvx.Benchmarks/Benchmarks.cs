using System.IO.Compression;
using BenchmarkDotNet.Attributes;
using Gvx.Erofs;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Tcpip;

namespace Gvx.Benchmarks;

internal static class Data
{
    /// <summary>Same generator as oracle patternBytes is not needed: checksum cost is data independent.</summary>
    public static byte[] Pattern(int n, int seed)
    {
        var b = new byte[n];
        new Random(seed).NextBytes(b);
        return b;
    }

    public static string Golden(params string[] parts)
    {
        string? dir = AppContext.BaseDirectory;
        while (dir is not null && !Directory.Exists(Path.Combine(dir, "tests", "golden")))
        {
            dir = Path.GetDirectoryName(dir);
        }
        return Path.Combine([dir ?? throw new DirectoryNotFoundException("tests/golden"), "tests", "golden", .. parts]);
    }
}

[Config(typeof(PortConfig))]
public class ChecksumBench
{
    private byte[] _buf = [];
    private int _off;
    private int _n;

    [Params("64/off0", "64/off1", "1500/off0", "1500/off1", "9000/off0", "9000/off1", "65536/off0", "65536/off1")]
    public string Case { get; set; } = "";

    [GlobalSetup]
    public void Setup()
    {
        _buf = Data.Pattern((1 << 16) + 64, 9);
        string[] p = Case.Split("/off");
        _n = int.Parse(p[0]);
        _off = int.Parse(p[1]);
    }

    [Benchmark(Description = "Checksum")]
    public ushort Checksum() => Gvx.Tcpip.Checksum.Calculate(_buf.AsSpan(_off, _n), 0);
}

[Config(typeof(PortConfig))]
public class BitmapBench
{
    private Bitmap _fd;
    private Bitmap _flip;
    private Bitmap _iter;

    [GlobalSetup]
    public void Setup()
    {
        _fd = new Bitmap(4096);
        for (uint i = 0; i < 4000; i++)
        {
            _fd.Add(i);
        }
        _flip = new Bitmap(1 << 16);
        _iter = new Bitmap(1 << 16);
        for (uint i = 0; i < 1 << 16; i += 5)
        {
            _iter.Add(i);
        }
    }

    [Benchmark(Description = "Bitmap/AddRemoveFirstZero")]
    public void AddRemoveFirstZero()
    {
        for (uint i = 100; i < 164; i++)
        {
            _fd.Remove(i);
        }
        for (int i = 0; i < 64; i++)
        {
            _fd.TryFirstZero(0, out uint z);
            _fd.Add(z);
        }
    }

    [Benchmark(Description = "Bitmap/FlipRange")]
    public void FlipRange()
    {
        _flip.FlipRange(3, (1 << 16) - 70);
        _flip.FlipRange(100, 300);
    }

    [Benchmark(Description = "Bitmap/ForEach")]
    public ulong ForEach()
    {
        var v = new SumVisitor();
        _iter.ForEach(0, 1 << 16, ref v);
        return v.Sum;
    }

    private struct SumVisitor : IBitVisitor
    {
        public ulong Sum;

        public bool Visit(uint index)
        {
            Sum += index;
            return true;
        }
    }
}

[Config(typeof(PortConfig))]
public class ErofsBench
{
    private Image _img = null!;
    private Inode _many;
    private Inode _sparse;
    private string _path = "";

    [GlobalSetup]
    public void Setup()
    {
        using var gz = new GZipStream(File.OpenRead(Data.Golden("erofs", "test.img.gz")), CompressionMode.Decompress);
        _path = Path.GetTempFileName();
        using (var f = File.Create(_path))
        {
            gz.CopyTo(f);
        }
        // Map the file, as Go does, so both sides read through the page cache.
        _img = Image.Open(File.OpenHandle(_path));
        _img.Inode(_img.RootNid(), out Inode root);
        _many = Child(Child(root, "etc"u8), "many"u8);
        _sparse = Child(root, "sparse"u8);
    }

    private Inode Child(Inode dir, ReadOnlySpan<byte> name)
    {
        if (dir.Lookup(name, out ulong nid) != Errno.NOERRNO || _img.Inode(nid, out Inode ino) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("lookup failed");
        }
        return ino;
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _img.Dispose();
        File.Delete(_path);
    }

    [Benchmark(Description = "Erofs/Lookup/hit")]
    public ulong LookupHit()
    {
        _many.Lookup("file-0777"u8, out ulong nid);
        return nid;
    }

    [Benchmark(Description = "Erofs/Lookup/miss")]
    public Errno LookupMiss() => _many.Lookup("file-9999"u8, out _);

    [Benchmark(Description = "Erofs/Inode")]
    public ulong DecodeInode()
    {
        _img.Inode(_many.Nid(), out Inode ino);
        return ino.Size();
    }

    [Benchmark(Description = "Erofs/IterDirents")]
    public ulong IterDirents()
    {
        var v = new NidSum();
        _many.IterDirents(ref v);
        return v.Sum;
    }

    private struct NidSum : IDirentVisitor
    {
        public ulong Sum;

        public Errno Visit(ReadOnlySpan<byte> name, byte type, ulong nid)
        {
            Sum += nid;
            return Errno.NOERRNO;
        }
    }

    [Benchmark(Description = "Erofs/MapBlocks/chunked")]
    public ulong MapBlocksChunked()
    {
        ulong off = 0;
        while (off < _sparse.Size())
        {
            _sparse.MapBlocks(off, out Extent e);
            off = e.Off + e.Length;
        }
        return off;
    }
}

[Config(typeof(PortConfig))]
public class SafememBench
{
    private BlockSeq _seq;
    private BlockSeq _dst;

    [GlobalSetup]
    public void Setup()
    {
        var src = new byte[8192];
        var blocks = new Block[16];
        for (int i = 0; i < blocks.Length; i++)
        {
            blocks[i] = Block.FromSafeSlice(src, i * 512, 256);
        }
        _seq = BlockSeq.FromSlice(blocks);
        _dst = BlockSeq.Of(Block.FromSafeSlice(new byte[4096]));
    }

    [Benchmark(Description = "Safemem/CopySeq")]
    public ulong CopySeq()
    {
        BlockSeq.CopySeq(_dst, _seq, out ulong n);
        return n;
    }

    [Benchmark(Description = "Safemem/DropFirstWalk")]
    public ulong DropFirstWalk()
    {
        ulong sink = 0;
        for (var s = _seq; !s.IsEmpty; s = s.DropFirst64(100))
        {
            sink += s.NumBytes;
        }
        return sink;
    }

    [Benchmark(Description = "Safemem/ZeroSeq")]
    public ulong ZeroSeq()
    {
        BlockSeq.ZeroSeq(_seq, out ulong n);
        return n;
    }
}
