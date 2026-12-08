// Differential tests for pkg/sentry/fsimpl/chunkcache
// (oracle/golden_chunkcache.go). ChunkMem and Backend mirror the oracle's
// chunkcacheMem and chunkcacheBackend.

using System.Globalization;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Fsimpl.Chunkcache;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using CC = Gvx.Sentry.Fsimpl.Chunkcache.Chunkcache;
using CChunk = Gvx.Sentry.Fsimpl.Chunkcache.Chunk;

namespace Gvx.Tests;

public class ChunkcacheGoldenTests
{
    private static readonly CultureInfo s_inv = CultureInfo.InvariantCulture;

    private static int I(string s) => int.Parse(s, s_inv);

    private static ulong U(string s) => ulong.Parse(s, s_inv);

    private static long L(string s) => long.Parse(s, s_inv);

    private static string B(bool b) => b ? "true" : "false";

    private static string E(Errno e) => e switch
    {
        Errno.NOERRNO => "0",
        GoErr.EOF => "EOF",
        _ => ((ulong)e).ToString(s_inv),
    };

    private static Errno ParseErr(string s) => s == "0" ? Errno.NOERRNO : (Errno)U(s);

    private static string Prefix(string[] f) => string.Join(' ', f[..Array.IndexOf(f, "=>")]) + " =>";

    [Fact]
    public void MaxFillAndTryIncRef()
    {
        string[] lines = Golden.Lines("chunkcache", "maxfill.txt");
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            if (f[0] == "tryincref")
            {
                var r = new AtomicBitops.Int64(L(f[1]));
                bool ok = CC.TryIncRef(ref r);
                Assert.Equal(line, $"{Prefix(f)} {B(ok)} {r.Load()}");
                continue;
            }
            MappableRange got = CC.MaxFillRange(new MappableRange(U(f[0]), U(f[1])), new MappableRange(U(f[2]), U(f[3])));
            Assert.Equal(line, $"{Prefix(f)} {got.Start} {got.End}");
        }
    }

    [Fact]
    public void ReadAtToBlocks()
    {
        string[] lines = Golden.Lines("chunkcache", "readat.txt");
        Assert.Equal(1500, lines.Length);
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            int i = I(f[1]), size = I(f[2]), mode = I(f[3]), shortN = I(f[4]), failAt = I(f[5]);
            byte[] src = OracleData.PatternBytes(size, (ulong)i);
            string descs = f[6].Trim('[', ']');
            var blocks = new List<Block>();
            var bufs = new List<byte[]>();
            foreach (string d in descs.Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                string[] p = d.Split(':');
                byte[] buf = new byte[I(p[0])];
                bufs.Add(buf);
                blocks.Add(p[1] == "true" ? Block.FromUnsafeSlice(buf) : Block.FromSafeSlice(buf));
            }
            long off = L(f[7]);
            Errno ReadAt(Span<byte> p, long o, out int n)
            {
                n = 0;
                switch (mode)
                {
                    case 3:
                        return GoErr.EOF;
                    case 2:
                        if (o >= failAt)
                        {
                            return Errno.EIO;
                        }
                        ReadOnlySpan<byte> s = src.AsSpan((int)o, (int)(Math.Min(failAt, src.Length) - o));
                        n = Math.Min(s.Length, p.Length);
                        s[..n].CopyTo(p);
                        return n < p.Length ? Errno.EIO : Errno.NOERRNO;
                }
                if (o >= src.Length)
                {
                    return mode == 1 ? Errno.NOERRNO : GoErr.EOF;
                }
                ReadOnlySpan<byte> rest = src.AsSpan((int)o);
                n = Math.Min(rest.Length, p.Length);
                rest[..n].CopyTo(p);
                if (mode == 1)
                {
                    n = Math.Min(n, shortN);
                    return Errno.NOERRNO;
                }
                return n < p.Length ? GoErr.EOF : Errno.NOERRNO;
            }
            Errno err = CC.ReadAtToBlocks(BlockSeq.FromSlice([.. blocks]), off, ReadAt, out ulong done, out long noff);
            byte[] all = [.. bufs.SelectMany(b => b)];
            Assert.Equal(line, $"{Prefix(f)} {done} {noff} {E(err)} {OracleData.Fnv(all)}");
        }
    }

    private sealed class Seen(int limit) : IIterDirentsCallback
    {
        public readonly List<string> Items = [];

        public Errno Handle(Dirent d)
        {
            if (Items.Count == limit)
            {
                return Errno.EINVAL;
            }
            Items.Add($"{d.Name}/{d.Ino}/{d.NextOff}");
            return Errno.NOERRNO;
        }
    }

    [Fact]
    public void DirCursor()
    {
        string[] lines = Golden.Lines("chunkcache", "dircursor.txt");
        DirCursor c = new();
        int n = 0, gen = 0;
        bool loadFails = false;
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            string got;
            switch (f[0])
            {
                case "new":
                    c = new DirCursor();
                    n = I(f[1]);
                    gen = 0;
                    loadFails = false;
                    got = line;
                    break;
                case "loadfails":
                    loadFails = !loadFails;
                    got = $"loadfails {B(loadFails)}";
                    break;
                case "iter":
                {
                    var cb = new Seen(I(f[1]));
                    Errno err = c.IterDirents(cb, (out Dirent[]? ds) =>
                    {
                        ds = null;
                        if (loadFails)
                        {
                            return Errno.EIO;
                        }
                        gen++;
                        ds = new Dirent[n];
                        for (int i = 0; i < n; i++)
                        {
                            ds[i] = new Dirent { Name = ByteString.FromString($"g{gen}e{i}"), Type = 8, Ino = (ulong)((100 * gen) + i), NextOff = i + 1 };
                        }
                        return Errno.NOERRNO;
                    });
                    got = $"{Prefix(f)} {E(err)} [{string.Join(',', cb.Items)}]";
                    break;
                }
                case "seek":
                {
                    Errno err = c.SeekDir(L(f[1]), I(f[2]), out long off);
                    got = $"{Prefix(f)} {off} {E(err)}";
                    break;
                }
                default:
                    throw new InvalidDataException(line);
            }
            Assert.Equal(line, got);
        }
    }

    private sealed class Space(int id, List<string> log) : IMappingSpace
    {
        public void Invalidate(AddrRange ar, InvalidateOpts opts) =>
            log.Add($"{id}{ar}{(opts.InvalidatePrivate ? "true" : "false")}");
    }

    // The oracle's chunkcacheMem.
    private sealed class ChunkMem : IChunkMemory, IHostWriteNoter
    {
        public ulong Next = 0x10000;
        public readonly List<FileRange> Allocs = [];
        public readonly List<byte[]> Bufs = [];
        public int Held;
        public int SplitEvery;
        public bool FailAlloc;
        public readonly List<string> Notes = [];

        public Errno AllocateChunk(ulong length, out FileRange fr)
        {
            fr = default;
            if (FailAlloc)
            {
                return Errno.ENOMEM;
            }
            fr = new FileRange(Next, Next + length);
            Next += length + 0x3000;
            Allocs.Add(fr);
            Bufs.Add(new byte[length]);
            Held++;
            return Errno.NOERRNO;
        }

        public Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs)
        {
            for (int i = 0; i < Allocs.Count; i++)
            {
                FileRange a = Allocs[i];
                if (fr.Start >= a.Start && fr.End <= a.End)
                {
                    int lo = (int)(fr.Start - a.Start), len = (int)fr.Length();
                    if (SplitEvery > 0 && i % SplitEvery == SplitEvery - 1 && len > 1)
                    {
                        int h = len / 2;
                        bs = BlockSeq.FromSlice([Block.FromSafeSlice(Bufs[i], lo, h), Block.FromSafeSlice(Bufs[i], lo + h, len - h)]);
                    }
                    else
                    {
                        bs = BlockSeq.Of(Block.FromSafeSlice(Bufs[i], lo, len));
                    }
                    return Errno.NOERRNO;
                }
            }
            throw new InvalidOperationException($"no allocation holds {fr}");
        }

        public void IncRef(FileRange fr, uint memCgID)
        {
        }

        public void DecRef(FileRange fr) => Held--;

        public void NoteHostWrite(FileRange fr) => Notes.Add($"{fr.Start:x}-{fr.End:x}");

        public MemoryType MemoryType() => Gvx.MemoryType.WriteBack;

        public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => throw new NotSupportedException();

        public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => throw new NotSupportedException();

        public Errno DataFD(FileRange fr, out long fd)
        {
            fd = -1;
            return Errno.NOERRNO;
        }

        public long FD() => -1;

        public override string ToString() => "mem";
    }

    // The oracle's chunkcacheBackend.
    private sealed class Backend(Cache c, IChunkMemory? mem, byte[] data) : ICacheBackend
    {
        public byte[] Data = data;
        public bool Attached;
        public bool Writable;
        public Errno PrepErr;
        public int ReadErr = -1;
        public Errno FlushErr;
        public readonly List<string> Log = [];

        public IChunkMemory? ChunkMemory() => mem;

        public ulong FileSizeLocked() => (ulong)Data.Length;

        public Errno CanTranslateLocked(bool write)
        {
            if (!Attached)
            {
                return Errno.ENODEV;
            }
            return write && !Writable ? Errno.EACCES : Errno.NOERRNO;
        }

        public Errno PrepareAddMappingLocked()
        {
            Log.Add("prepare");
            if (PrepErr != Errno.NOERRNO)
            {
                return PrepErr;
            }
            if (!Attached)
            {
                Attached = true;
                c.Chunks = [];
                c.Active.Store(true);
            }
            return Errno.NOERRNO;
        }

        public Errno ReadChunkAtLocked(Span<byte> dst, long off)
        {
            Log.Add($"read {off} {dst.Length}");
            if ((int)(off >> CC.ChunkShift) == ReadErr)
            {
                return Errno.EIO;
            }
            if (off >= Data.Length)
            {
                return GoErr.EOF;
            }
            ReadOnlySpan<byte> rest = Data.AsSpan((int)off);
            int n = Math.Min(rest.Length, dst.Length);
            rest[..n].CopyTo(dst);
            return n < dst.Length ? GoErr.EOF : Errno.NOERRNO;
        }

        public Errno FlushLocked(ulong start, ulong end)
        {
            Log.Add($"flush {start} {end}");
            if (FlushErr != Errno.NOERRNO)
            {
                return FlushErr;
            }
            if (c.Chunks is null)
            {
                return Errno.NOERRNO;
            }
            foreach (ulong idx in c.Chunks.Keys.Order())
            {
                CChunk ch = c.Chunks[idx];
                ulong chBase = idx << CC.ChunkShift;
                if (!ch.Dirty || chBase >= end || chBase + CC.ChunkSize <= start)
                {
                    continue;
                }
                if (chBase < (ulong)Data.Length)
                {
                    int n = (int)Math.Min((ulong)CC.ChunkSize, (ulong)Data.Length - chBase);
                    ch.Span[..n].CopyTo(Data.AsSpan((int)chBase));
                }
                if (c.WritableMaps == 0)
                {
                    ch.Dirty = false;
                }
            }
            return Errno.NOERRNO;
        }

        public void DropBackendLocked()
        {
            Log.Add("dropbackend");
            Attached = false;
        }

        public Errno TranslateError(Errno err) => err == Errno.ENOMEM ? Errno.ENOSPC : err;
    }

    private readonly record struct Mapping(Space Ms, AddrRange Ar, ulong Off, bool Writable);

    [Fact]
    public void Cache()
    {
        string[] lines = Golden.Lines("chunkcache", "cache.txt");
        Assert.True(lines.Length > 8000);
        IContext ctx = Context.Background();
        Cache c = new();
        Backend b = null!;
        ChunkMem? mem = null;
        var invals = new List<string>();
        Space[] spaces = [new Space(0, invals), new Space(1, invals)];
        var maps = new List<Mapping>();
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            string got;
            switch (f[0])
            {
                case "new":
                {
                    int script = I(f[1]), memKind = I(f[2]), size = I(f[3]);
                    mem = memKind > 0 ? new ChunkMem { SplitEvery = memKind == 2 ? 3 : 0 } : null;
                    c = new Cache();
                    b = new Backend(c, mem, OracleData.PatternBytes(size, (ulong)script)) { Writable = f[4] == "true" };
                    c.Init(b);
                    maps.Clear();
                    invals.Clear();
                    Assert.Equal(line, line);
                    continue;
                }
                case "state":
                {
                    var cs = new List<string>();
                    if (c.Chunks is not null)
                    {
                        foreach (ulong idx in c.Chunks.Keys.Order())
                        {
                            CChunk ch = c.Chunks[idx];
                            cs.Add($"{idx}:{B(ch.Dirty)}:{ch.FR.Start}:{OracleData.Fnv(ch.Span)}");
                        }
                    }
                    invals.Sort(StringComparer.Ordinal);
                    int held = mem?.Held ?? 0;
                    string notes = mem is null ? "" : string.Join(',', mem.Notes);
                    mem?.Notes.Clear();
                    got = $"state {B(c.Active.Load())} {B(c.Chunks is null)} [{string.Join(' ', cs)}] {c.WritableMaps} {E(c.WBErr)} {OracleData.Fnv(b.Data)} {b.Data.Length} {held} [{string.Join(' ', invals)}] [{notes}] [{string.Join(',', b.Log)}]";
                    invals.Clear();
                    b.Log.Clear();
                    break;
                }
                case "translate":
                {
                    ulong start = U(f[1]), end = U(f[2]), ostart = U(f[3]), oend = U(f[4]);
                    AccessType at = f[5] == "true" ? AccessType.ReadWrite : AccessType.ReadOnly;
                    Errno err = c.Translate(ctx, new MappableRange(start, end), new MappableRange(ostart, oend), at, out Translation[] ts, out bool bus);
                    var parts = new List<string>();
                    foreach (Translation t in ts)
                    {
                        string kind = mem is not null && ReferenceEquals(t.File, mem) ? "mem" : "heap";
                        Errno merr = t.File!.MapInternal(t.FileRange(), at, out BlockSeq bs);
                        var hb = new List<byte>();
                        for (; !bs.IsEmpty; bs = bs.Tail())
                        {
                            hb.AddRange(bs.Head().ToSpan().ToArray());
                        }
                        parts.Add($"{t.Source.Start}-{t.Source.End}:{kind}:{t.Offset}:{t.Perms}:{E(merr)}:{OracleData.Fnv([.. hb])}");
                    }
                    got = $"{Prefix(f)} {(bus ? "bus:" : "")}{E(err)} [{string.Join(' ', parts)}]";
                    break;
                }
                case "addmap":
                {
                    int si = I(f[1]);
                    ulong arStart = U(f[2]), npages = U(f[3]), off = U(f[4]);
                    bool writable = f[5] == "true";
                    var ar = new AddrRange(new Addr(arStart), new Addr(arStart + (npages * 4096)));
                    Errno err = c.AddMapping(ctx, spaces[si], ar, off, writable);
                    if (err == Errno.NOERRNO)
                    {
                        maps.Add(new Mapping(spaces[si], ar, off, writable));
                    }
                    got = $"{Prefix(f)} {E(err)}";
                    break;
                }
                case "rmmap":
                {
                    int i = I(f[1]);
                    Mapping m = maps[i];
                    maps.RemoveAt(i);
                    c.RemoveMapping(ctx, m.Ms, m.Ar, m.Off, m.Writable);
                    got = line;
                    break;
                }
                case "copythrough":
                    lock (c.DataMu)
                    {
                        c.CopyThroughLocked(L(f[1]), OracleData.PatternBytes(I(f[2]), U(f[3])));
                    }
                    got = line;
                    break;
                case "zero":
                    lock (c.DataMu)
                    {
                        c.ZeroLocked(U(f[1]), U(f[2]));
                    }
                    got = line;
                    break;
                case "punch":
                    c.Punched(U(f[1]), U(f[2]));
                    got = line;
                    break;
                case "shrink":
                {
                    ulong ns = U(f[1]);
                    List<CChunk> dropped;
                    lock (c.DataMu)
                    {
                        dropped = c.ShrinkLocked(ns);
                        b.Data = b.Data[..(int)ns];
                    }
                    c.InvalidateShrink(ns, dropped);
                    got = $"{Prefix(f)} {dropped.Count}";
                    break;
                }
                case "shift":
                {
                    ulong start = U(f[1]), k = U(f[2]);
                    bool fail = f[3] == "true";
                    bool ran = false;
                    Errno err = c.ShiftFrom(start, () =>
                    {
                        ran = true;
                        if (fail)
                        {
                            return Errno.EINVAL;
                        }
                        int cut = (int)Math.Min(k, (ulong)b.Data.Length - start);
                        b.Data = [.. b.Data.AsSpan(0, (int)start), .. b.Data.AsSpan((int)start + cut)];
                        return Errno.NOERRNO;
                    });
                    got = $"{Prefix(f)} {E(err)} {B(ran)}";
                    break;
                }
                case "sync":
                    got = $"sync => {E(c.SyncData())}";
                    break;
                case "flushrange":
                    got = $"{Prefix(f)} {E(c.FlushRange(U(f[1]), U(f[2])))}";
                    break;
                case "note":
                    c.NoteWritebackErr(ParseErr(f[1]));
                    got = line;
                    break;
                case "take":
                    got = $"take => {E(c.TakeWritebackErr())}";
                    break;
                case "flushdrop":
                {
                    Errno err;
                    lock (c.MapsMu)
                    {
                        lock (c.DataMu)
                        {
                            err = c.FlushAndDropLocked();
                        }
                    }
                    got = $"flushdrop => {E(err)}";
                    break;
                }
                case "rearm":
                {
                    Errno err;
                    lock (c.MapsMu)
                    {
                        lock (c.DataMu)
                        {
                            err = c.RearmMappedLocked(b);
                        }
                    }
                    got = $"rearm => {E(err)}";
                    break;
                }
                case "invunsav":
                    got = $"invunsav => {E(c.InvalidateUnsavable(ctx))}";
                    break;
                case "chunk":
                {
                    Errno err;
                    CChunk? ch;
                    lock (c.DataMu)
                    {
                        err = c.ChunkLocked(U(f[1]), out ch);
                    }
                    got = $"{Prefix(f)} {E(err)} {(ch is null ? "nil" : OracleData.Fnv(ch.Span))}";
                    break;
                }
                case "markdirty":
                    lock (c.DataMu)
                    {
                        c.MarkDirtyLocked(U(f[1]), U(f[2]));
                    }
                    got = line;
                    break;
                case "set":
                {
                    b.PrepErr = ParseErr(f[3]);
                    b.ReadErr = I(f[4]);
                    b.FlushErr = ParseErr(f[5]);
                    b.Writable = f[6] == "true";
                    if (mem is not null)
                    {
                        mem.FailAlloc = f[7] == "true";
                    }
                    got = line;
                    break;
                }
                case "skip":
                    got = line;
                    break;
                default:
                    throw new InvalidDataException(line);
            }
            Assert.Equal(line, got);
        }
    }

    // Heap-backed cache with every chunk loaded, for allocation tests and benchmarks.
    private sealed class HeapBackend(Cache c, int size) : ICacheBackend
    {
        public IChunkMemory? ChunkMemory() => null;

        public ulong FileSizeLocked() => (ulong)size;

        public Errno CanTranslateLocked(bool write) => Errno.NOERRNO;

        public Errno PrepareAddMappingLocked()
        {
            c.Chunks ??= [];
            c.Active.Store(true);
            return Errno.NOERRNO;
        }

        public Errno ReadChunkAtLocked(Span<byte> dst, long off)
        {
            dst.Fill(1);
            return Errno.NOERRNO;
        }

        public Errno FlushLocked(ulong start, ulong end) => Errno.NOERRNO;

        public void DropBackendLocked()
        {
        }

        public Errno TranslateError(Errno err) => err;
    }

    [Fact]
    public void ChunkHitsDoNotAllocate()
    {
        var c = new Cache();
        c.Init(new HeapBackend(c, 4 * CC.ChunkSize));
        c.Chunks = [];
        c.Active.Store(true);
        byte[] src = new byte[4096];
        long sink = 0;
        lock (c.DataMu)
        {
            for (ulong i = 0; i < 4; i++)
            {
                Assert.Equal(Errno.NOERRNO, c.ChunkLocked(i, out _));
            }
        }
        long bytes = Alloc.Min(() =>
        {
            lock (c.DataMu)
            {
                for (int i = 0; i < 1000; i++)
                {
                    c.ChunkLocked((ulong)(i & 3), out CChunk? ch);
                    sink += ch!.Span[i & 0xfff];
                    c.CopyThroughLocked((i & 3) * 8192, src);
                    c.ZeroLocked(100, 200);
                    c.MarkDirtyLocked(0, 4096);
                }
            }
        });
        Assert.Equal(0, bytes);
        Assert.NotEqual(-1, sink);
    }

    private struct SliceReader(byte[] src) : IReadAt
    {
        public readonly Errno ReadAt(Span<byte> p, long off, out int n)
        {
            n = Math.Min(p.Length, src.Length - (int)off);
            src.AsSpan((int)off, n).CopyTo(p);
            return n < p.Length ? GoErr.EOF : Errno.NOERRNO;
        }
    }

    [Fact]
    public void ReadAtToBlocksDoesNotAllocate()
    {
        byte[] src = OracleData.PatternBytes(1 << 16, 1);
        byte[] dst = new byte[4096];
        var reader = new SliceReader(src);
        ulong sink = 0;
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 1000; i++)
            {
                CC.ReadAtToBlocks(BlockSeq.Of(Block.FromSafeSlice(dst)), i * 16, ref reader, out ulong done, out _);
                sink += done;
            }
        });
        Assert.Equal(0, bytes);
        Assert.NotEqual(0UL, sink);
    }

    [Fact]
    public void ChunkWritesReachTheMemoryFile()
    {
        var mem = new ChunkMem();
        Assert.Equal(Errno.NOERRNO, CC.NewChunk(mem, out CChunk? ch));
        var c = new Cache { Chunks = new Dictionary<ulong, CChunk> { [0] = ch! } };
        ulong chBase = ch!.FR.Start;
        c.CopyThroughLocked(100, [1, 2, 3]);
        c.ZeroLocked(200, 300);
        Assert.Empty(c.ShrinkLocked(CC.ChunkSize - 16));
        Assert.Equal([$"{chBase + 100:x}-{chBase + 103:x}", $"{chBase + 200:x}-{chBase + 300:x}", $"{chBase + CC.ChunkSize - 16:x}-{chBase + CC.ChunkSize:x}"], mem.Notes);
        ch.NoteWrite(5, 5);
        Assert.Equal(3, mem.Notes.Count);
        ch.Release();
        Assert.Equal(0, mem.Held);
        Assert.Null(ch.Mem);
    }

    [Fact]
    public void IsHostDiskFull()
    {
        Assert.True(CC.IsHostDiskFull(Errno.ENOSPC));
        Assert.True(CC.IsHostDiskFull(Errno.EDQUOT));
        Assert.False(CC.IsHostDiskFull(Errno.EIO));
    }
}
