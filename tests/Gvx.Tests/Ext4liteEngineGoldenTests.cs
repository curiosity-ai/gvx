// Replays tests/golden/ext4lite/engine.txt (oracle/ext4liteshadow/emit.go):
// the Go engine formats volumes in an in-memory host file and drives the
// node API. The C# engine runs the same operations on the same memory file
// and must produce the same results, the same host calls, and the same image
// bytes. The structural dump of each scenario is also read back from the Go
// image itself (the "blocks" lines), so the C# reader mounts Go images.

using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Ext4lite;
using E4 = Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite;

namespace Gvx.Tests;

/// <summary>An in-memory host file that digests its calls (twin of e4MemFile in the oracle).</summary>
internal sealed class E4MemFile : IHostFile
{
    public byte[] Data = [];
    public int Len;
    public byte[] Synced = [];
    public StorageTier TierValue;
    public ulong Avail = 1UL << 40;
    public ulong TraceHash;
    public int Calls;

    public ReadOnlySpan<byte> Bytes => Data.AsSpan(0, Len);

    public List<string>? Log;

    public void Add(string s)
    {
        Log?.Add(s);
        Span<byte> b = stackalloc byte[8];
        for (int i = 0; i < 8; i++)
        {
            b[i] = (byte)(TraceHash >> (8 * i));
        }
        ulong h = Fnv(14695981039346656037UL, b);
        TraceHash = Fnv(h, Encoding.ASCII.GetBytes(s));
        Calls++;
    }

    public static ulong Fnv(ulong h, ReadOnlySpan<byte> p)
    {
        foreach (byte c in p)
        {
            h ^= c;
            h *= 1099511628211UL;
        }
        return h;
    }

    public static ulong Sum(ReadOnlySpan<byte> p) => Fnv(14695981039346656037UL, p);

    private void Grow(long size)
    {
        if (size > Data.Length)
        {
            Array.Resize(ref Data, (int)Math.Max(size, Math.Min((long)Data.Length * 2, int.MaxValue / 2)));
        }
        if (size > Len)
        {
            Data.AsSpan(Len, (int)(size - Len)).Clear();
            Len = (int)size;
        }
    }

    public Ext4Error? ReadAt(Span<byte> p, long off, out int n)
    {
        Add($"R {off} {p.Length}");
        int c = 0;
        if (off < Len)
        {
            c = Math.Min(p.Length, Len - (int)off);
            Data.AsSpan((int)off, c).CopyTo(p);
        }
        p[c..].Clear();
        n = p.Length;
        return null;
    }

    public Ext4Error? WriteAt(ReadOnlySpan<byte> p, long off, out int n)
    {
        Add($"W {off} {p.Length} {Sum(p):x}");
        Grow(off + p.Length);
        p.CopyTo(Data.AsSpan((int)off));
        n = p.Length;
        return null;
    }

    public Ext4Error? Sync()
    {
        Add("S");
        Synced = Bytes.ToArray();
        return null;
    }

    public Ext4Error? Size(out long size)
    {
        size = Len;
        return null;
    }

    public Ext4Error? EnsureSize(long size)
    {
        Add($"E {size}");
        if (size <= Len)
        {
            return null;
        }
        if (TierValue == StorageTier.Fallback)
        {
            size = (size + OsHostFile.FallbackStep - 1) & ~(OsHostFile.FallbackStep - 1);
        }
        Grow(size);
        return null;
    }

    public Ext4Error? Truncate(long size)
    {
        Add($"T {size}");
        if (size < Len)
        {
            Len = (int)size;
        }
        else
        {
            Grow(size);
        }
        return null;
    }

    public Ext4Error? PunchHole(long off, long length)
    {
        Add($"P {off} {length}");
        if (TierValue == StorageTier.Fallback)
        {
            return null;
        }
        long end = Math.Min(off + length, Len);
        if (off < end)
        {
            Data.AsSpan((int)off, (int)(end - off)).Clear();
        }
        return null;
    }

    public Ext4Error? EnsureRange(long off, long length)
    {
        Add($"G {off} {length}");
        Grow(off + length);
        return null;
    }

    public Ext4Error? AvailBytes(out ulong avail)
    {
        avail = Avail;
        return null;
    }

    public StorageTier Tier() => TierValue;

    public Ext4Error? Close()
    {
        Add("C");
        return null;
    }

    public void SetData(byte[] d)
    {
        Data = d;
        Len = d.Length;
    }
}

/// <summary>The C# twin of the e4Run driver of the oracle.</summary>
internal sealed class E4Run
{
    public static readonly Tstamp Now = new(1700000000, 123456789);

    public readonly E4MemFile F;
    public VolumeEngine? V;
    public readonly SortedDictionary<uint, Node> Held = [];
    public readonly StringBuilder Out = new();

    public E4Run(StorageTier tier) => F = new E4MemFile { TierValue = tier };

    public static string Err(Ext4Error? err)
    {
        if (err is null)
        {
            return "ok";
        }
        Errno e = Ext4Error.ToLinuxErr(err);
        return $"err {(int)e} {GoText.Quote(err.Message)}";
    }

    public static byte[] Pattern(uint seed, int n)
    {
        byte[] b = new byte[n];
        uint x = seed * 2654435761 + 1;
        for (int i = 0; i < n; i++)
        {
            x = x * 1664525 + 1013904223;
            b[i] = (byte)(x >> 24);
        }
        return b;
    }

    public Ext4Error? Open(bool readOnly = false)
    {
        Ext4Error? err = VolumeEngine.Open(F, new VolumeOpenOptions { ReadOnly = readOnly, Now = () => Now }, out VolumeEngine? v);
        if (err is not null)
        {
            return err;
        }
        v!.AssertGate = true;
        V = v;
        return null;
    }

    public string WithNode(uint ino, Func<Node, string> fn)
    {
        if (Held.TryGetValue(ino, out Node? h))
        {
            return fn(h);
        }
        Ext4Error? err = V!.GetNode(ino, out Node? n);
        if (err is not null)
        {
            return Err(err);
        }
        try
        {
            return fn(n!);
        }
        finally
        {
            V.PutNode(n!);
        }
    }

    public string Gated(Func<string> fn)
    {
        V!.Gate.EnterOp();
        try
        {
            return fn();
        }
        finally
        {
            V.Gate.Exit();
        }
    }

    public string Create(uint parent, string name, ushort mode) => WithNode(parent, p => Gated(() =>
    {
        Ext4Error? err = V!.NewNode(mode, 1000, 1000, 0, Now, out Node? n);
        if (err is not null)
        {
            return Err(err);
        }
        string Fail(Ext4Error e)
        {
            n!.Mu.Lock();
            n.Links = 0;
            n.Mu.Unlock();
            V.PutNode(n);
            return Err(e);
        }
        bool isDir = (mode & E4.ModeTypeMask) == E4.ModeDir;
        if (isDir)
        {
            err = n!.InitDir(parent);
            if (err is not null)
            {
                return Fail(err);
            }
        }
        n!.Mu.Lock();
        n.Links = isDir ? 2u : 1u;
        n.MarkDirtyLocked();
        n.Mu.Unlock();
        err = p.AddEntry(new ByteString(Encoding.UTF8.GetBytes(name)), n.Ino, n.FileType());
        if (err is not null)
        {
            return Fail(err);
        }
        if (isDir)
        {
            p.Mu.Lock();
            p.Links++;
            p.MarkDirtyLocked();
            p.Mu.Unlock();
        }
        uint ino = n.Ino;
        V.PutNode(n);
        return $"ok ino={ino}";
    }));

    public string Symlink(uint parent, string name, string target) => WithNode(parent, p => Gated(() =>
    {
        Ext4Error? err = V!.NewNode((ushort)(E4.ModeSymlink | 0x1FF), 1000, 1000, 0, Now, out Node? n);
        if (err is not null)
        {
            return Err(err);
        }
        err = n!.WriteAt(Encoding.UTF8.GetBytes(target), 0, out _);
        if (err is not null)
        {
            V.PutNode(n);
            return Err(err);
        }
        n.Mu.Lock();
        n.Links = 1;
        n.MarkDirtyLocked();
        n.Mu.Unlock();
        err = p.AddEntry(new ByteString(Encoding.UTF8.GetBytes(name)), n.Ino, n.FileType());
        if (err is not null)
        {
            n.Mu.Lock();
            n.Links = 0;
            n.Mu.Unlock();
            V.PutNode(n);
            return Err(err);
        }
        uint ino = n.Ino;
        V.PutNode(n);
        return $"ok ino={ino}";
    }));

    public string Unlink(uint parent, string name) => WithNode(parent, p =>
    {
        byte[] nb = Encoding.UTF8.GetBytes(name);
        Ext4Error? err = p.Lookup(nb, out uint ino, out _);
        if (err is not null)
        {
            return Err(err);
        }
        return WithNode(ino, c =>
        {
            if (c.IsDir())
            {
                err = c.IsEmptyDir(out bool empty);
                if (err is not null)
                {
                    return Err(err);
                }
                if (!empty)
                {
                    return "notempty";
                }
            }
            return Gated(() =>
            {
                err = p.RemoveEntry(nb);
                if (err is not null)
                {
                    return Err(err);
                }
                c.Mu.Lock();
                bool isDir = c.IsDir();
                if (isDir)
                {
                    c.Links = 0;
                }
                else if (c.Links > 0)
                {
                    c.Links--;
                }
                c.MarkDirtyLocked();
                c.Mu.Unlock();
                if (isDir)
                {
                    p.Mu.Lock();
                    p.Links--;
                    p.MarkDirtyLocked();
                    p.Mu.Unlock();
                }
                return "ok";
            });
        });
    });

    public string Link(uint parent, string name, uint ino) => WithNode(parent, p => WithNode(ino, c => c.IsDir() ? "isdir" : Gated(() =>
    {
        Ext4Error? err = p.AddEntry(new ByteString(Encoding.UTF8.GetBytes(name)), c.Ino, c.FileType());
        if (err is not null)
        {
            return Err(err);
        }
        c.Mu.Lock();
        c.Links++;
        c.MarkDirtyLocked();
        c.Mu.Unlock();
        return "ok";
    })));

    public string Write(uint ino, long off, int n, uint seed) => WithNode(ino, nd => Gated(() =>
    {
        Ext4Error? err = nd.WriteAt(Pattern(seed, n), off, out int w);
        return $"{w} {Err(err)}";
    }));

    public string Read(uint ino, long off, int n) => WithNode(ino, nd =>
    {
        byte[] buf = new byte[n];
        Ext4Error? err = nd.ReadAt(buf, off, out int got);
        return $"{got} {E4MemFile.Sum(buf.AsSpan(0, got)):x} {Err(err)}";
    });

    public string NodeOp(uint ino, Func<Node, Ext4Error?> fn) => WithNode(ino, nd => Gated(() => Err(fn(nd))));

    public static string Exts(List<Extent> list)
    {
        var b = new StringBuilder("[");
        for (int i = 0; i < list.Count; i++)
        {
            if (i > 0)
            {
                b.Append(',');
            }
            Extent e = list[i];
            b.Append(CultureInfo.InvariantCulture, $"{e.Lblk}+{e.N}@{e.Pblk}{(e.Uninit ? "u" : "")}");
        }
        return b.Append(']').ToString();
    }

    private static string Oct(uint v) => Convert.ToString(v, 8);

    public string Stat(uint ino) => WithNode(ino, n =>
    {
        n.Mu.RLock();
        try
        {
            return $"mode={Oct(n.Mode)} links={n.Links} size={n.Size} blocks={n.Nblocks} flags={n.Flags:x} exts={Exts(n.Exts)}";
        }
        finally
        {
            n.Mu.RUnlock();
        }
    });

    public string Readdir(uint ino, ulong pos) => WithNode(ino, n =>
    {
        Ext4Error? err = n.EntriesFrom(pos, out List<DirEnt>? ents);
        if (err is not null)
        {
            return Err(err);
        }
        var b = new StringBuilder("ok");
        foreach (DirEnt e in ents!)
        {
            b.Append(CultureInfo.InvariantCulture, $" {GoText.Quote(e.Name.Span)}:{e.Ino}:{e.Ft}:{e.Next}");
        }
        return b.ToString();
    });

    /// <summary>The names of a directory other than . and .. (twin of e4Run.entries).</summary>
    public string Entries(uint ino)
    {
        Ext4Error? err = V!.GetNode(ino, out Node? n);
        if (err is not null)
        {
            return $"0 {Err(err)}";
        }
        try
        {
            err = n!.EntriesFrom(0, out List<DirEnt>? ents);
            if (err is not null)
            {
                return $"0 {Err(err)}";
            }
            int count = ents!.Count(e => !e.Name.Span.SequenceEqual("."u8) && !e.Name.Span.SequenceEqual(".."u8));
            return $"{count} ok";
        }
        finally
        {
            V.PutNode(n!);
        }
    }

    public void ReleaseHeld()
    {
        foreach (Node n in Held.Values)
        {
            V!.PutNode(n);
        }
        Held.Clear();
    }

    public void Crash()
    {
        Held.Clear();
        F.SetData((byte[])F.Synced.Clone());
        V = null;
    }

    public string ImageLine(string tag)
    {
        byte[] s = SHA256.HashData(F.Bytes);
        return $"image {tag} {F.Len} {Convert.ToHexStringLower(s.AsSpan(0, 16))}";
    }

    /// <summary>Walks the tree of a read-only mount (twin of e4Run.dump).</summary>
    public static List<string> Dump(IHostFile f)
    {
        var lines = new List<string>();
        Ext4Error? err = VolumeEngine.Open(f, new VolumeOpenOptions { ReadOnly = true, Now = () => Now }, out VolumeEngine? v);
        if (err is not null)
        {
            lines.Add($"dump {Err(err)}");
            return lines;
        }
        lines.Add($"dump groups={v!.Groups.Count} free={v.FreeBlocksTotal}/{v.FreeInodesTotal}");
        var seen = new HashSet<uint>();
        void Walk(string path, uint ino)
        {
            if (seen.Contains(ino))
            {
                lines.Add($"node {path} loop {ino}");
                return;
            }
            err = v.GetNode(ino, out Node? n);
            if (err is not null)
            {
                lines.Add($"node {path} {Err(err)}");
                return;
            }
            try
            {
                byte[] buf = new byte[Math.Min(n!.Size, 1UL << 26)];
                n.ReadAt(buf, 0, out int got);
                n.ListXattr(out List<string>? names);
                var xs = new StringBuilder();
                foreach (string x in names ?? [])
                {
                    n.GetXattr(x, out byte[]? val);
                    xs.Append(CultureInfo.InvariantCulture, $" {x}={E4MemFile.Sum(val):x}");
                }
                lines.Add($"node {path} ino={ino} mode={Oct(n.Mode)} links={n.Links} size={n.Size} blocks={n.Nblocks} data={E4MemFile.Sum(buf.AsSpan(0, got)):x} exts={Exts(n.Exts)} xattrs=[{xs}]");
                if (!n.IsDir())
                {
                    return;
                }
                seen.Add(ino);
                err = n.EntriesFrom(0, out List<DirEnt>? ents);
                if (err is not null)
                {
                    lines.Add($"dir {path} {Err(err)}");
                    return;
                }
                foreach (DirEnt e in ents!)
                {
                    string name = Encoding.UTF8.GetString(e.Name.Span);
                    if (name is "." or "..")
                    {
                        continue;
                    }
                    Walk(path + "/" + name, e.Ino);
                }
            }
            finally
            {
                v.PutNode(n!);
            }
        }
        Walk("", E4.RootIno);
        _ = v.Close();
        return lines;
    }
}

[Collection(Ext4liteCollection.Name)]
public sealed class Ext4liteEngineGoldenTests
{
    private static uint Seed(string name) => (uint)E4MemFile.Sum(Encoding.UTF8.GetBytes(name));

    [Fact]
    public void ReplaysGoScenarios()
    {
        string[] lines = Golden.Lines("ext4lite", "engine.txt");
        Action<Span<byte>> saved = E4.RandRead;
        try
        {
            Replay(lines);
        }
        finally
        {
            E4.RandRead = saved;
        }
    }

    private static void Replay(string[] lines)
    {
        E4Run? r = null;
        uint randState = 0;
        E4.RandRead = b =>
        {
            for (int i = 0; i < b.Length; i++)
            {
                randState = randState * 1664525 + 1013904223;
                b[i] = (byte)(randState >> 24);
            }
        };
        List<string>? dump = null;
        int dumpAt = 0;
        string scenario = "";
        for (int li = 0; li < lines.Length; li++)
        {
            string line = lines[li];
            if (dump is not null && dumpAt < dump.Count)
            {
                Assert.True(dump[dumpAt] == line, $"{scenario} line {li + 1}: dump mismatch\n go: {line}\n c#: {dump[dumpAt]}");
                dumpAt++;
                continue;
            }
            dump = null;
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "scenario":
                    scenario = f[1];
                    randState = Seed(scenario);
                    r = new E4Run(int.Parse(f[2]["tier=".Length..]) == 2 ? StorageTier.Fallback : StorageTier.Native);
                    break;
                case "op":
                {
                    int eq = line.IndexOf(" = ", StringComparison.Ordinal);
                    int bar = line.LastIndexOf(" | ", StringComparison.Ordinal);
                    string[] desc = line[3..eq].Split(' ');
                    string want = line[(eq + 3)..bar];
                    int calls0 = r!.F.Calls;
                    r.F.Log = [];
                    string got = Run(r, desc[1..]);
                    string gotLine = $"op {desc[0]} {string.Join(' ', desc[1..])} = {got} | {r.F.Calls - calls0} {r.F.TraceHash:x16}";
                    Assert.True(gotLine == line, $"{scenario} line {li + 1}:\n go: {line}\n c#: {gotLine}\n c# host calls:\n  {string.Join("\n  ", r.F.Log)}");
                    _ = want;
                    break;
                }
                case "image":
                    Assert.Equal(line, r!.ImageLine(f[1]));
                    break;
                case "dump":
                    dump = E4Run.Dump(r!.F);
                    dumpAt = 0;
                    li--;
                    break;
                case "notes":
                    Assert.Equal(line, "notes [" + string.Join(" ", r!.V!.RepairNotes.Select(GoText.Quote)) + "]");
                    break;
                case "blocks":
                    CheckGoImage(r!, f, lines, li);
                    break;
                default:
                    Assert.Fail($"unknown line {line}");
                    break;
            }
        }
    }

    // Rebuilds the Go image from its nonzero blocks, checks that it equals the
    // C# image, and mounts it with the C# reader.
    private static void CheckGoImage(E4Run r, string[] f, string[] lines, int li)
    {
        long size = long.Parse(f[1]);
        byte[] z = Convert.FromBase64String(f[2]);
        using var zs = new ZLibStream(new MemoryStream(z), CompressionMode.Decompress);
        using var ms = new MemoryStream();
        zs.CopyTo(ms);
        byte[] raw = ms.ToArray();
        byte[] img = new byte[size];
        for (int p = 0; p < raw.Length;)
        {
            int blk = int.Parse(Encoding.ASCII.GetString(raw, p, 8), NumberStyles.HexNumber);
            p += 8;
            int n = (int)Math.Min(E4.BlockSize, size - (long)blk * E4.BlockSize);
            raw.AsSpan(p, n).CopyTo(img.AsSpan(blk * E4.BlockSize));
            p += n;
        }
        Assert.True(img.AsSpan().SequenceEqual(r.F.Bytes), "the Go image differs from the C# image");
        var goFile = new E4MemFile { TierValue = r.F.TierValue };
        goFile.SetData(img);
        List<string> dump = E4Run.Dump(goFile);
        int start = Array.FindLastIndex(lines, li, l => l.StartsWith("dump ", StringComparison.Ordinal));
        for (int i = 0; i < dump.Count; i++)
        {
            Assert.Equal(lines[start + i], dump[i]);
        }
    }

    private static string Run(E4Run r, string[] d)
    {
        uint U(int i) => uint.Parse(d[i], CultureInfo.InvariantCulture);
        ulong UL(int i) => ulong.Parse(d[i], CultureInfo.InvariantCulture);
        long L(int i) => long.Parse(d[i], CultureInfo.InvariantCulture);
        switch (d[0])
        {
            case "mkfs":
                return E4Run.Err(E4.FormatVolume(r.F, E4Run.Now));
            case "open":
                return E4Run.Err(r.Open());
            case "close":
                return E4Run.Err(r.V!.Close());
            case "create":
                return r.Create(U(1), d[2], (ushort)Convert.ToUInt32(d[3], 8));
            case "symlink":
                return r.Symlink(U(1), d[2], new string('t', int.Parse(d[3], CultureInfo.InvariantCulture)));
            case "write":
                return r.Write(U(1), L(2), int.Parse(d[3], CultureInfo.InvariantCulture), U(4));
            case "read":
                return r.Read(U(1), L(2), int.Parse(d[3], CultureInfo.InvariantCulture));
            case "trunc":
                return r.NodeOp(U(1), n => n.Truncate(UL(2)));
            case "punch":
                return r.NodeOp(U(1), n => n.PunchHole(UL(2), UL(3)));
            case "prealloc":
                return r.NodeOp(U(1), n => n.Preallocate(UL(2), UL(3), d[4] == "true"));
            case "zero":
                return r.NodeOp(U(1), n => n.ZeroRange(UL(2), UL(3), d[4] == "true"));
            case "collapse":
                return r.NodeOp(U(1), n => n.CollapseRange(UL(2), UL(3)));
            case "insert":
                return r.NodeOp(U(1), n => n.InsertRange(UL(2), UL(3)));
            case "setx":
            {
                int flags = int.Parse(d[5], CultureInfo.InvariantCulture);
                byte[] val = E4Run.Pattern(U(4), int.Parse(d[3], CultureInfo.InvariantCulture));
                return r.NodeOp(U(1), n => n.SetXattr(d[2], val, flags == 1, flags == 2));
            }
            case "rmx":
                return r.NodeOp(U(1), n => n.RemoveXattr(d[2]));
            case "link":
                return r.Link(U(1), d[2], U(3));
            case "unlink":
                return r.Unlink(U(1), d[2]);
            case "hold":
            {
                uint ino = U(1);
                if (r.Held.ContainsKey(ino))
                {
                    return "ok";
                }
                Ext4Error? err = r.V!.GetNode(ino, out Node? n);
                if (err is not null)
                {
                    return E4Run.Err(err);
                }
                r.Held[ino] = n!;
                return "ok";
            }
            case "readdir":
                return r.Readdir(U(1), UL(2));
            case "entries":
                return r.Entries(U(1));
            case "stat":
                return r.Stat(U(1));
            case "sync":
                return E4Run.Err(r.V!.Sync());
            case "reopen":
            {
                r.ReleaseHeld();
                string s = E4Run.Err(r.V!.Close());
                return s != "ok" ? s : E4Run.Err(r.Open());
            }
            case "crash":
                r.Crash();
                return E4Run.Err(r.Open());
            case "statfs":
            {
                StatfsInfo s = r.V!.Statfs();
                return $"{s.Blocks} {s.Bfree} {s.Files} {s.Ffree}";
            }
            case "set-error":
                r.ReleaseHeld();
                r.Crash();
                r.F.Data[E4.SuperOffset + E4.SbState] |= (byte)E4.StateError;
                r.F.Synced = r.F.Bytes.ToArray();
                return E4Run.Err(r.Open());
            default:
                throw new InvalidOperationException($"unknown op {d[0]}");
        }
    }
}

/// <summary>Serializes the ext4lite tests that change package-level test hooks.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class Ext4liteCollection
{
    public const string Name = "Ext4lite";
}
