using System.Text;
using Gvx.Erofs;
using Gvx.Errors;
using Gvx.Oci;
using Image = Gvx.Erofs.Image;

namespace Gvx.Tests;

/// <summary>
/// Replays tests/golden/oci (oracle/golden_oci.go): the C# compiler must emit
/// byte-identical images and stats, or the same error text, as the Go compiler.
/// </summary>
public sealed class OciGoldenTests
{
    private sealed record Case(string Name, int BlockSize, string Limits, string Result);

    private static readonly Dictionary<string, Case> s_cases = Load();

    private static Dictionary<string, Case> Load()
    {
        string[] lines = Golden.Lines("oci", "cases.txt");
        var d = new Dictionary<string, Case>();
        for (int i = 0; i + 1 < lines.Length; i += 2)
        {
            string[] c = lines[i].Split(' ');
            Assert.Equal("case", c[0]);
            d[c[1]] = new Case(c[1], int.Parse(c[2]), c[3], lines[i + 1]);
        }
        return d;
    }

    public static TheoryData<string> Cases()
    {
        var t = new TheoryData<string>();
        foreach (string name in Load().Keys)
        {
            t.Add(name);
        }
        return t;
    }

    internal static byte[] Input(string name) => Golden.Gunzip("oci", "in", name + ".gz");

    private static Limits ParseLimits(string spec)
    {
        if (spec == "-")
        {
            return default;
        }
        Assert.StartsWith("D:", spec);
        Limits lim = Limits.Default();
        foreach (string kv in spec[2..].Split(','))
        {
            string[] p = kv.Split('=');
            long v = long.Parse(p[1]);
            switch (p[0])
            {
                case "L": lim.MaxLayerBytes = v; break;
                case "E": lim.MaxEntryBytes = v; break;
                case "N": lim.MaxEntries = v; break;
                case "Z": lim.MaxZstdWindowBytes = (ulong)v; break;
                case "J": lim.MaxJSONBytes = v; break;
                default: throw new FormatException(kv);
            }
        }
        return lim;
    }

    private static string HexList(IReadOnlyList<ByteString> xs) =>
        xs.Count == 0 ? "-" : string.Join(",", xs.Select(x => Convert.ToHexStringLower(x.Span)));

    [Theory]
    [MemberData(nameof(Cases))]
    public void CompileMatchesGo(string name)
    {
        Case c = s_cases[name];
        byte[] input = Input(name);
        var img = new MemoryImageFile();
        CompileStats? stats = null;
        Exception? err = null;
        try
        {
            stats = Oci.Oci.CompileTarToEROFSWithOptions(new MemoryStream(input), img, new CompileOptions { Limits = ParseLimits(c.Limits), BlockSize = c.BlockSize });
        }
        catch (OciException e)
        {
            err = e;
        }

        string[] want = c.Result.Split(' ');
        if (want[0] == "err")
        {
            Assert.True(err is not null, $"{name}: compile succeeded, Go failed with {Encoding.UTF8.GetString(Convert.FromHexString(want[2]))}");
            string wantMsg = Encoding.UTF8.GetString(Convert.FromHexString(want[2]));
            Assert.Equal(wantMsg, err.Message);
            Assert.Equal(want[1] == "1", OciException.IsLimitExceeded(err));
            return;
        }
        Assert.True(err is null, $"{name}: {err?.Message}");
        string got = $"ok {stats!.SHA256Hex} {stats.BlockSize} {stats.TotalBytes} {stats.TotalBlocks} {stats.InodeCount} {HexList(stats.OpaqueDirs)} {HexList(stats.Whiteouts)}";
        Assert.Equal(c.Result, got);
        Assert.Equal(stats.TotalBytes, img.Length);
        WalkImage(img.ToArray(), stats);
    }

    /// <summary>Opens a compiled image with the C# EROFS reader and reads every inode.</summary>
    private static void WalkImage(byte[] image, CompileStats stats)
    {
        using var img = Image.FromBytes(image);
        Assert.Equal(stats.TotalBlocks, img.Blocks());
        Assert.Equal(stats.InodeCount, img.SuperBlock.Inodes);
        Assert.Equal((uint)stats.BlockSize, img.BlockSize());
        var seen = new HashSet<ulong>();
        Walk(img, img.RootNid(), seen, 0);
        Assert.Equal(stats.InodeCount, (ulong)seen.Count);
    }

    private struct Kids(List<(ByteString Name, ulong Nid)> kids) : IDirentVisitor
    {
        public readonly Errno Visit(ReadOnlySpan<byte> name, byte type, ulong nid)
        {
            if (!name.SequenceEqual("."u8) && !name.SequenceEqual(".."u8))
            {
                kids.Add((new ByteString(name), nid));
            }
            return Errno.NOERRNO;
        }
    }

    private static void Walk(Image img, ulong nid, HashSet<ulong> seen, int depth)
    {
        Assert.True(depth < 4096);
        Assert.Equal(Errno.NOERRNO, img.Inode(nid, out Inode ino));
        seen.Add(nid);
        Assert.Equal(Errno.NOERRNO, ino.ListXattrs(out var names));
        foreach (ByteString n in names)
        {
            Assert.Equal(Errno.NOERRNO, ino.GetXattr(n, out _));
        }
        if (ino.IsDir())
        {
            var kids = new List<(ByteString, ulong)>();
            var v = new Kids(kids);
            Assert.Equal(Errno.NOERRNO, ino.IterDirents(ref v));
            foreach ((ByteString name, ulong child) in kids)
            {
                Assert.Equal(Errno.NOERRNO, ino.Lookup(name, out ulong got));
                Assert.Equal(child, got);
                if (!seen.Contains(child))
                {
                    Walk(img, child, seen, depth + 1);
                }
            }
        }
        else if (ino.IsSymlink())
        {
            Assert.Equal(Errno.NOERRNO, ino.Readlink(out var t));
            Assert.Equal(ino.Size(), (ulong)t.Length);
        }
        else if (ino.IsRegular())
        {
            for (ulong off = 0; off < ino.Size();)
            {
                Assert.Equal(Errno.NOERRNO, ino.MapBlocks(off, out Extent e));
                ulong end = Math.Min(e.Off + e.Length, ino.Size());
                if (e.Mapped)
                {
                    Assert.Equal(Errno.NOERRNO, img.BytesAt(e.ImageOff + (off - e.Off), end - off, out _));
                }
                off = end;
            }
        }
    }

    [Fact]
    public void FileImageMatchesMemoryImage()
    {
        byte[] input = Input("every-entry-type");
        string path = Path.GetTempFileName();
        try
        {
            CompileStats fromFile;
            using (var h = File.OpenHandle(path, FileMode.Create, FileAccess.ReadWrite))
            {
                fromFile = Oci.Oci.CompileTarToEROFS(new MemoryStream(input), new FileImageFile(h));
            }
            var mem = new MemoryImageFile();
            CompileStats fromMem = Oci.Oci.CompileTarToEROFS(new MemoryStream(input), mem);
            Assert.Equal(fromMem.SHA256Hex, fromFile.SHA256Hex);
            Assert.Equal(mem.ToArray(), File.ReadAllBytes(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void ValidBlockSizeMatchesGo()
    {
        foreach (int bs in new[] { 4096, 8192, 16384, 32768, 65536 })
        {
            Assert.True(Oci.Oci.ValidBlockSize(bs));
        }
        foreach (int bs in new[] { -4096, 0, 1, 512, 2048, 4097, 5000, 8191, 131072, 1 << 20 })
        {
            Assert.False(Oci.Oci.ValidBlockSize(bs));
        }
    }

    [Fact]
    public void BombStopsEarlyWithoutDrainingTheInput()
    {
        byte[] input = Input("bomb-gzip");
        var src = new MemoryStream(input);
        var img = new MemoryImageFile();
        Limits lim = Limits.Default() with { MaxLayerBytes = 4 << 20, MaxEntryBytes = 64 << 20 };
        var e = Assert.Throws<OciException>(() => Oci.Oci.CompileTarToEROFSWithLimits(src, img, lim));
        Assert.True(OciException.IsLimitExceeded(e));
        Assert.True(img.Length <= lim.MaxLayerBytes + (1 << 20));
        Assert.True(src.Position < src.Length, "the compiler drained the whole bomb");
    }

    [Fact]
    public void ImageBudgetSpansLayersAndDiffIDIsVerified()
    {
        byte[] input = Input("plain-gzip");
        var budget = new ByteBudget("decompressed image size", 1 << 30);
        Oci.Oci.CompileLayer(new MemoryStream(input), new MemoryImageFile(), Limits.Default(), 4096, budget, null);
        long used = (1L << 30) - budget.Remaining;
        Assert.True(used > 0);
        var small = new ByteBudget("decompressed image size", used - 1);
        var e = Assert.Throws<OciException>(() => Oci.Oci.CompileLayer(new MemoryStream(input), new MemoryImageFile(), Limits.Default(), 4096, small, null));
        Assert.True(OciException.IsLimitExceeded(e));

        byte[] raw = Input("plain");
        string diff = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(raw));
        Oci.Oci.CompileLayer(new MemoryStream(input), new MemoryImageFile(), Limits.Default(), 4096, null, diff);
        var m = Assert.Throws<DigestMismatchException>(() => Oci.Oci.CompileLayer(new MemoryStream(input), new MemoryImageFile(), Limits.Default(), 4096, null, new string('0', 64)));
        Assert.StartsWith("oci: content digest mismatch: layer diff ID is " + diff, m.Message);
    }

    [Fact]
    public void MemoryDependsOnEntryCountNotLayerSize()
    {
        byte[] input = Input("large-file");
        var img = new MemoryImageFile(16 << 20);
        var src = new MemoryStream(input);
        for (int i = 0; i < 2; i++)
        {
            src.Position = 0;
            img.Reset();
            Oci.Oci.CompileTarToEROFS(src, img);
        }
        long allocated = Alloc.MinWindows(() =>
        {
            src.Position = 0;
            img.Reset();
            return Alloc.Bytes(() => Oci.Oci.CompileTarToEROFS(src, img));
        });
        // The layer holds 9 MiB of file data; the compiler keeps only fixed buffers.
        Assert.True(allocated < 256 << 10, $"compiling a 9 MiB layer allocated {allocated} bytes");
    }

    /// <summary>Divergence: libzstd reports every corrupt block as "zstd: corrupt input".</summary>
    [Fact]
    public void CorruptZstdBlockReportsGenericMessage()
    {
        byte[] raw = Input("plain");
        var buf = new MemoryStream();
        using (var z = new System.IO.Compression.ZstandardStream(buf, System.IO.Compression.CompressionLevel.Optimal, leaveOpen: true))
        {
            z.Write(raw);
        }
        byte[] input = buf.ToArray();
        for (int i = 16; i < input.Length - 8; i++)
        {
            input[i] ^= 0xA5;
        }
        var e = Assert.Throws<OciException>(() => Oci.Oci.CompileTarToEROFS(new MemoryStream(input), new MemoryImageFile()));
        Assert.Contains("zstd: corrupt input", e.Message);
        Assert.False(OciException.IsLimitExceeded(e));
    }

    /// <summary>Divergence: with several invalid limits, the first field in declaration order wins.</summary>
    [Fact]
    public void ValidateReportsFirstInvalidFieldInDeclarationOrder()
    {
        Limits lim = Limits.Default() with { MaxEntries = 0, MaxBlobBytes = -1 };
        var e = Assert.Throws<OciException>(() => Oci.Oci.CompileTarToEROFSWithLimits(new MemoryStream(Input("plain")), new MemoryImageFile(), lim));
        Assert.Equal("oci: limit MaxBlobBytes must be positive, got -1", e.Message);
    }
}
