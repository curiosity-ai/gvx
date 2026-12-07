using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using Gvx.Erofs;
using Gvx.Errors;

namespace Gvx.Tests;

/// <summary>
/// Reads tests/golden/erofs/test.img (compiled by the Go pkg/oci compiler)
/// with the C# reader and reproduces the dump the Go reader wrote.
/// </summary>
public sealed class ErofsGoldenTests
{
    private static readonly byte[] s_image = Golden.Gunzip("erofs", "test.img.gz");
    private static readonly string[] s_dump = Golden.Lines("erofs", "dump.txt");

    [Fact]
    public void InMemoryImageMatchesGoDump()
    {
        using var img = Image.FromBytes((byte[])s_image.Clone());
        CompareDump(img);
    }

    [Fact]
    public void MappedFileImageMatchesGoDump()
    {
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, s_image);
            using var img = Image.Open(File.OpenHandle(path));
            CompareDump(img);
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static void CompareDump(Image img)
    {
        var got = new List<string>();
        var sb = img.SuperBlock;
        got.Add($"S {sb.BlockSizeBits} {sb.RootNid} {sb.Inodes} {sb.Blocks} {sb.MetaBlockAddr}");
        DumpTree(got, img, img.RootNid(), "/");
        string[] wantTree = [.. s_dump.Where(l => !l.StartsWith("L ") && !l.StartsWith("R ") && !l.StartsWith("I "))];
        Assert.Equal(wantTree.Length, got.Count);
        for (int i = 0; i < got.Count; i++)
        {
            Assert.True(wantTree[i] == got[i], $"line {i}:\nwant {wantTree[i]}\n got {got[i]}");
        }
        CheckErrorLines(img);
    }

    private static void CheckErrorLines(Image img)
    {
        Assert.Equal(Errno.NOERRNO, img.Inode(img.RootNid(), out Inode root));
        Assert.Equal(Errno.NOERRNO, root.Lookup("etc"u8, out ulong etcNid));
        Assert.Equal(Errno.NOERRNO, img.Inode(etcNid, out Inode etc));
        Assert.Equal(Errno.NOERRNO, etc.Lookup("one"u8, out ulong oneNid));
        Assert.Equal(Errno.NOERRNO, img.Inode(oneNid, out Inode one));
        int n = 0;
        foreach (string line in s_dump)
        {
            if (line.StartsWith("L "))
            {
                int q1 = line.IndexOf('"');
                int q2 = line.LastIndexOf('"');
                string dir = line[2..(q1 - 1)];
                byte[] name = GoUnquote(line[(q1 + 1)..q2]);
                string want = line[(q2 + 2)..];
                Inode d = dir == "/etc" ? etc : one;
                Assert.True(want == ErrName(d.Lookup(name, out _)), line);
                n++;
            }
            else if (line.StartsWith("R "))
            {
                Assert.Equal(line, $"R /etc/one {ErrName(one.Readlink(out _))}");
                n++;
            }
            else if (line.StartsWith("I "))
            {
                ulong nid = ulong.Parse(line.Split(' ')[1]);
                Assert.Equal(line, $"I {nid} {ErrName(img.Inode(nid, out _))}");
                n++;
            }
        }
        Assert.Equal(13, n);
    }

    private static string ErrName(Errno e) => e switch
    {
        Errno.NOERRNO => "ok",
        _ => e.ToString(),
    };

    /// <summary>Decodes the subset of Go %q escapes the oracle emits.</summary>
    private static byte[] GoUnquote(string s)
    {
        var o = new List<byte>();
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] != '\\')
            {
                o.AddRange(Encoding.UTF8.GetBytes(s[i].ToString()));
                continue;
            }
            char c = s[++i];
            switch (c)
            {
                case 'x':
                    o.Add(Convert.ToByte(s.Substring(i + 1, 2), 16));
                    i += 2;
                    break;
                case '\\' or '"':
                    o.Add((byte)c);
                    break;
                default:
                    throw new FormatException($"unsupported escape \\{c}");
            }
        }
        return [.. o];
    }

    private static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    private static string B(bool b) => b ? "true" : "false";

    private static string Join(string p, string name) => p == "/" ? "/" + name : p + "/" + name;

    private sealed class Child(ByteString name, ulong nid)
    {
        public ByteString Name = name;
        public ulong Nid = nid;
    }

    private struct CollectVisitor(List<string> output, string path, List<Child> kids) : IDirentVisitor
    {
        public readonly Errno Visit(ReadOnlySpan<byte> name, byte type, ulong nid)
        {
            output.Add($"D {path} {Hex(name)} {type} {nid}");
            if (!name.SequenceEqual("."u8) && !name.SequenceEqual(".."u8))
            {
                kids.Add(new Child(new ByteString(name), nid));
            }
            return Errno.NOERRNO;
        }
    }

    private static void DumpTree(List<string> o, Image img, ulong nid, string p)
    {
        Assert.Equal(Errno.NOERRNO, img.Inode(nid, out Inode ino));
        o.Add($"N {p} {nid} {Convert.ToString(ino.Mode(), 8)} {ino.UID()} {ino.GID()} {ino.Nlink()} {ino.Size()} {ino.Mtime()} {ino.MtimeNsec()} {ino.Layout()} {ino.DataLayout()}");
        Assert.Equal(Errno.NOERRNO, ino.ListXattrs(out var names));
        foreach (var n in names)
        {
            Assert.Equal(Errno.NOERRNO, ino.GetXattr(n, out var v));
            o.Add($"X {p} {n} {Hex(v)}");
        }
        if (ino.IsDir())
        {
            var kids = new List<Child>();
            var v = new CollectVisitor(o, p, kids);
            Assert.Equal(Errno.NOERRNO, ino.IterDirents(ref v));
            kids.Sort((a, b) => a.Name.CompareTo(b.Name));
            foreach (var k in kids)
            {
                Assert.Equal(Errno.NOERRNO, ino.Lookup(k.Name, out ulong got));
                Assert.Equal(k.Nid, got);
                DumpTree(o, img, k.Nid, Join(p, k.Name.ToString()));
            }
        }
        else if (ino.IsSymlink())
        {
            Assert.Equal(Errno.NOERRNO, ino.Readlink(out var t));
            o.Add($"K {p} {Hex(t)}");
        }
        else if (ino.IsCharDev() || ino.IsBlockDev())
        {
            var (maj, min) = ino.Rdev();
            o.Add($"V {p} {maj} {min}");
        }
        else if (ino.IsRegular())
        {
            using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] zeros = new byte[64 << 10];
            for (ulong off = 0; off < ino.Size();)
            {
                Assert.Equal(Errno.NOERRNO, ino.MapBlocks(off, out Extent e));
                o.Add($"E {p} {e.Off} {e.Length} {e.ImageOff} {B(e.Mapped)} {B(e.Inline)}");
                ulong end = Math.Min(e.Off + e.Length, ino.Size());
                if (e.Mapped)
                {
                    Assert.Equal(Errno.NOERRNO, img.BytesAt(e.ImageOff + (off - e.Off), end - off, out var data));
                    h.AppendData(data);
                }
                else
                {
                    for (ulong left = end - off; left > 0;)
                    {
                        int c = (int)Math.Min(left, (ulong)zeros.Length);
                        h.AppendData(zeros, 0, c);
                        left -= (ulong)c;
                    }
                }
                off = end;
            }
            o.Add($"C {p} {Hex(h.GetHashAndReset())}");
        }
    }

    [Fact]
    public void SuperBlockVariantsMatchGo()
    {
        foreach (string line in Golden.Lines("erofs", "superblock.txt"))
        {
            string[] f = line.Split(' ', 3);
            byte[] data = Golden.Bytes("erofs", $"sb-{f[1]}.bin");
            string got;
            try
            {
                using var img = Image.FromBytes(data);
                got = "ok";
            }
            catch (ErofsFormatException e)
            {
                got = e.Message;
            }
            Assert.Equal(f[2], got);
        }
    }

    [Fact]
    public void StructLayoutsMatchGo()
    {
        Assert.Equal(ErofsFormat.SuperBlockSize, Unsafe.SizeOf<SuperBlock>());
        Assert.Equal(ErofsFormat.InodeCompactSize, Unsafe.SizeOf<InodeCompact>());
        Assert.Equal(ErofsFormat.InodeExtendedSize, Unsafe.SizeOf<InodeExtended>());
        Assert.Equal(ErofsFormat.DirentSize, Unsafe.SizeOf<Dirent>());
        Assert.Equal(ErofsFormat.ChunkIndexSize, Unsafe.SizeOf<ChunkIndex>());
        Assert.Equal(ErofsFormat.SuperBlockChecksumOffset, (int)Marshal_OffsetOf<SuperBlock>(nameof(SuperBlock.Checksum)));
    }

    private static nint Marshal_OffsetOf<T>(string field) => System.Runtime.InteropServices.Marshal.OffsetOf<T>(field);

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        using var img = Image.FromBytes((byte[])s_image.Clone());
        Assert.Equal(Errno.NOERRNO, img.Inode(img.RootNid(), out Inode root));
        Assert.Equal(Errno.NOERRNO, root.Lookup("etc"u8, out ulong etcNid));
        Assert.Equal(Errno.NOERRNO, img.Inode(etcNid, out Inode etc));
        Assert.Equal(Errno.NOERRNO, etc.Lookup("many"u8, out ulong manyNid));
        Assert.Equal(Errno.NOERRNO, img.Inode(manyNid, out Inode many));
        var counter = new CountVisitor();
        Warm(many, ref counter);
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 100; i++)
        {
            Warm(many, ref counter);
        }
        Assert.Equal(0, GC.GetAllocatedBytesForCurrentThread() - before);
    }

    // Plain comparisons: xunit's Assert.Equal allocates for enums.
    private static void Warm(Inode many, ref CountVisitor counter)
    {
        if (many.Lookup("file-0777"u8, out _) != Errno.NOERRNO ||
            many.Lookup("file-9999"u8, out _) != Errno.ENOENT ||
            many.IterDirents(ref counter) != Errno.NOERRNO)
        {
            Assert.Fail("unexpected errno");
        }
    }

    private struct CountVisitor : IDirentVisitor
    {
        public int Count;

        public Errno Visit(ReadOnlySpan<byte> name, byte type, ulong nid)
        {
            Count++;
            return Errno.NOERRNO;
        }
    }
}
