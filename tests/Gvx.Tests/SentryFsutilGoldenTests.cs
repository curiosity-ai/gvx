// Differential tests for pkg/sentry/fsutil, replaying the files of
// tests/golden/sentryfsutil (oracle/golden_sentryfsutil.go). The tests use
// the global dirty and mapped memory accounting, so they run alone.

using System.Globalization;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Fsutil;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;
using FsutilPkg = Gvx.Sentry.Fsutil.Fsutil;
using MemutilPkg = Gvx.Memutil.Memutil;
using UsagePkg = Gvx.Sentry.Usage.Usage;

namespace Gvx.Tests;

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class SentryFsutilCollection
{
    public const string Name = "sentryfsutil";
}

[Collection(SentryFsutilCollection.Name)]
public sealed class SentryFsutilGoldenTests
{
    private static readonly ulong Pg = HostArch.PageSize;

    private static ulong U(string s) => ulong.Parse(s, CultureInfo.InvariantCulture);

    private static string S(ulong v) => v.ToString(CultureInfo.InvariantCulture);

    private static string E(Errno e) => e == Errno.NOERRNO ? "0" : e == GoErr.EOF ? "EOF" : S((ulong)e);

    private static string B(bool b) => b ? "true" : "false";

    private static string H(uint h) => h.ToString("x8", CultureInfo.InvariantCulture);

    private static byte SfByte(ulong off, byte seed) => (byte)((byte)(off * 13) + (byte)(off >> 12) + seed);

    private static byte[] ReadSeq(BlockSeq seq)
    {
        byte[] b = new byte[seq.NumBytes];
        Assert.Equal(Errno.NOERRNO, BlockSeq.CopySeq(BlockSeq.Of(Block.FromSafeSlice(b)), seq, out _));
        return b;
    }

    private static BlockSeq SeqOf(byte[] b) => BlockSeq.Of(Block.FromSafeSlice(b));

    private static (string Line, string Want) Split(string line)
    {
        int sep = line.IndexOf(" => ", StringComparison.Ordinal);
        return (line[..sep], line[(sep + 4)..]);
    }

    private static string DirtyDump(DirtySet s)
    {
        var parts = new List<string>();
        for (DirtySet.Iterator seg = s.FirstSegment(); seg.Ok; seg = seg.NextSegment())
        {
            parts.Add($"{S(seg.Start)}-{S(seg.End)}{(seg.Value.Keep ? "k" : "")}");
        }
        return parts.Count == 0 ? "empty" : string.Join(" ", parts);
    }

    private static string FrameDump(FrameRefSet s)
    {
        var parts = new List<string>();
        for (FrameRefSet.Iterator seg = s.FirstSegment(); seg.Ok; seg = seg.NextSegment())
        {
            parts.Add($"{S(seg.Start)}-{S(seg.End)}{seg.Value}");
        }
        return parts.Count == 0 ? "empty" : string.Join(" ", parts);
    }

    private static string CacheDump(FileRangeSet s)
    {
        var parts = new List<string>();
        for (FileRangeSet.Iterator seg = s.FirstSegment(); seg.Ok; seg = seg.NextSegment())
        {
            parts.Add($"{S(seg.Start)}-{S(seg.End)}@{S(seg.Value)}");
        }
        return parts.Count == 0 ? "empty" : string.Join(" ", parts);
    }

    private static string Mapped(MemoryLocked m)
    {
        var parts = new List<string>();
        for (uint cg = 0; cg < 3; cg++)
        {
            parts.Add(S(m.CopyPerCg(cg).Stats.Mapped));
        }
        return string.Join("/", parts);
    }

    private static string Calls(List<string> c) => c.Count == 0 ? "-" : string.Join(",", c);

    private static string Delta(ulong a, ulong b) => (unchecked((long)(b - a))).ToString(CultureInfo.InvariantCulture);

    [Fact]
    public void DirtySetMatchesGo()
    {
        var s = new DirtySet();
        foreach (string line in Golden.Lines("sentryfsutil", "dirty.txt"))
        {
            if (line == "new")
            {
                s.RemoveAllAndAccount();
                s = new DirtySet();
                continue;
            }
            (string op, string want) = Split(line);
            string[] a = op.Split(' ');
            (ulong d0, ulong wb0) = UsagePkg.DirtyMemoryAccounting.Copy();
            MappableRange mr = a.Length > 1 ? new MappableRange(U(a[1]), U(a[2])) : default;
            switch (a[0])
            {
                case "markdirty": s.MarkDirty(mr); break;
                case "keepdirty": s.KeepDirty(mr); break;
                case "markclean": s.MarkClean(mr); break;
                case "keepclean": s.KeepClean(mr); break;
                case "allowclean": s.AllowClean(mr); break;
                case "removeall": s.RemoveAllAndAccount(); break;
                default: throw new InvalidDataException(line);
            }
            (ulong d1, ulong wb1) = UsagePkg.DirtyMemoryAccounting.Copy();
            Assert.Equal(line, $"{op} => {Delta(d0, d1)} {Delta(wb0, wb1)} {DirtyDump(s)}");
        }
        s.RemoveAllAndAccount();
    }

    [Fact]
    public void FrameRefSetMatchesGo()
    {
        MemoryLocked? saved = UsagePkg.MemoryAccounting;
        try
        {
            var s = new FrameRefSet();
            foreach (string line in Golden.Lines("sentryfsutil", "frameref.txt"))
            {
                if (line == "new")
                {
                    UsagePkg.MemoryAccounting = MemoryLocked.NewMemoryLocked();
                    s = new FrameRefSet();
                    continue;
                }
                (string op, string _) = Split(line);
                string[] a = op.Split(' ');
                var fr = new FileRange(U(a[1]), U(a[2]));
                if (a[0] == "inc")
                {
                    s.IncRefAndAccount(fr, (uint)U(a[3]));
                }
                else
                {
                    s.DecRefAndAccount(fr);
                }
                Assert.Equal(line, $"{op} => {Mapped(UsagePkg.MemoryAccounting!)} {FrameDump(s)}");
            }
        }
        finally
        {
            // Never null: kernelsave scenarios account host file pmas on other threads.
            UsagePkg.MemoryAccounting = saved ?? MemoryLocked.NewMemoryLocked();
        }
    }

    private sealed class Reader(int mode, ulong errAt, byte seed)
    {
        public readonly List<string> Calls = [];

        public Errno ReadAt(IContext ctx, BlockSeq dsts, ulong off, out ulong n)
        {
            n = dsts.NumBytes;
            Errno err = Errno.NOERRNO;
            switch (mode)
            {
                case 1:
                    n = Math.Min(n, 1000);
                    break;
                case 2:
                    if (off >= errAt)
                    {
                        (n, err) = (0, Errno.EIO);
                    }
                    else if (off + n > errAt)
                    {
                        (n, err) = (errAt - off, Errno.EIO);
                    }
                    break;
            }
            Calls.Add($"{S(off)}:{S(n)}");
            byte[] buf = new byte[n];
            for (int i = 0; i < buf.Length; i++)
            {
                buf[i] = SfByte(off + (ulong)i, seed);
            }
            Assert.Equal(Errno.NOERRNO, BlockSeq.CopySeq(dsts, SeqOf(buf), out _));
            return err;
        }
    }

    private sealed class Writer(int mode, ulong errAt)
    {
        public readonly List<string> Calls = [];

        public Errno WriteAt(IContext ctx, BlockSeq srcs, ulong off, out ulong n)
        {
            n = srcs.NumBytes;
            Errno err = Errno.NOERRNO;
            switch (mode)
            {
                case 1:
                    n = Math.Min(n, 3000);
                    break;
                case 2:
                    if (off >= errAt)
                    {
                        (n, err) = (0, Errno.EIO);
                    }
                    else if (off + n > errAt)
                    {
                        (n, err) = (errAt - off, Errno.EIO);
                    }
                    break;
            }
            byte[] data = ReadSeq(srcs.TakeFirst64(n));
            Calls.Add($"{S(off)}:{S(n)}:{H(TcpTests.Fnv(data))}");
            return err;
        }
    }

    private static string CacheRead(FileRangeSet s, MemoryFile mf, MappableRange mr)
    {
        var parts = new List<string>();
        for (FileRangeSet.Iterator seg = s.LowerBoundSegment(mr.Start); seg.Ok && seg.Start < mr.End; seg = seg.NextSegment())
        {
            MappableRange sr = ((MappableRange)seg.Range).Intersect(mr);
            Errno err = mf.MapInternal(seg.FileRangeOf(sr), AccessType.ReadOnly, out BlockSeq ims);
            if (err != Errno.NOERRNO)
            {
                parts.Add("err " + E(err));
                continue;
            }
            parts.Add($"{S(sr.Start)}-{S(sr.End)}:{H(TcpTests.Fnv(ReadSeq(ims)))}");
        }
        return parts.Count == 0 ? "none" : string.Join(" ", parts);
    }

    [Fact]
    public void FileRangeSetMatchesGo()
    {
        if (!OperatingSystem.IsLinux() || Pg != 4096)
        {
            return;
        }
        IContext ctx = Context.Background();
        CancellationToken ct = TestContext.Current.CancellationToken;
        MemoryFile? mf = null;
        MemoryLocked? acct = null;
        var cache = new FileRangeSet();
        var dirty = new DirtySet();
        ulong d0 = 0, wb0 = 0;
        void Finish()
        {
            if (mf is not null)
            {
                cache.DropAll(mf);
                dirty.RemoveAllAndAccount();
                mf.Destroy();
            }
        }
        foreach (string line in Golden.Lines("sentryfsutil", "filerange.txt"))
        {
            if (line.StartsWith("new ", StringComparison.Ordinal))
            {
                Finish();
                acct = MemoryLocked.NewMemoryLocked();
                mf = PgallocGoldenTests.NewFile(line == "new true", acct);
                cache = new FileRangeSet();
                dirty = new DirtySet();
                (d0, wb0) = UsagePkg.DirtyMemoryAccounting.Copy();
                continue;
            }
            (string op, string _) = Split(line);
            string[] a = op.Split(' ');
            string res;
            switch (a[0])
            {
                case "fill":
                {
                    var req = new MappableRange(U(a[1]), U(a[2]));
                    var opt = new MappableRange(U(a[3]), U(a[4]));
                    var rd = new Reader((int)U(a[6]), U(a[7]), (byte)U(a[8]));
                    var opts = new AllocOpts { Kind = MemoryKind.PageCache, MemCgID = (uint)U(a[10]), Huge = a[9] == "true", Mode = (AllocationMode)U(a[11]) };
                    ReadAtFunc? readAt = a[6] == "3" ? null : rd.ReadAt;
                    Errno err = cache.Fill(ctx, req, opt, U(a[5]), mf!, opts, readAt, out ulong n);
                    res = $"{S(n)} {E(err)} {Calls(rd.Calls)} {CacheDump(cache)}";
                    break;
                }
                case "pages":
                    res = S(cache.PagesToFill(new MappableRange(U(a[1]), U(a[2])), new MappableRange(U(a[3]), U(a[4]))));
                    break;
                case "read":
                    res = CacheRead(cache, mf!, new MappableRange(U(a[1]), U(a[2])));
                    break;
                case "write":
                {
                    var mr = new MappableRange(U(a[1]), U(a[2]));
                    byte seed = (byte)U(a[3]);
                    bool keep = a[4] == "true";
                    var parts = new List<string>();
                    for (FileRangeSet.Iterator seg = cache.LowerBoundSegment(mr.Start); seg.Ok && seg.Start < mr.End; seg = seg.NextSegment())
                    {
                        MappableRange sr = ((MappableRange)seg.Range).Intersect(mr);
                        Assert.Equal(Errno.NOERRNO, mf!.MapInternal(seg.FileRangeOf(sr), AccessType.WriteOnly, out BlockSeq ims));
                        byte[] buf = new byte[sr.Length()];
                        for (int i = 0; i < buf.Length; i++)
                        {
                            buf[i] = SfByte(sr.Start + (ulong)i, seed);
                        }
                        Assert.Equal(Errno.NOERRNO, BlockSeq.CopySeq(ims, SeqOf(buf), out _));
                        if (keep)
                        {
                            dirty.KeepDirty(sr);
                        }
                        else
                        {
                            dirty.MarkDirty(sr);
                        }
                        parts.Add($"{S(sr.Start)}-{S(sr.End)}");
                    }
                    res = Calls(parts) + " " + DirtyDump(dirty);
                    break;
                }
                case "truncate":
                {
                    ulong n = cache.Truncate(U(a[1]), mf!);
                    Assert.Equal(Errno.NOERRNO, mf!.WaitReleaserIdle(ct));
                    res = $"{S(n)} {CacheDump(cache)}";
                    break;
                }
                case "drop":
                {
                    var mr = new MappableRange(U(a[1]), U(a[2]));
                    cache.Drop(mr, mf!);
                    dirty.KeepClean(mr);
                    Assert.Equal(Errno.NOERRNO, mf!.WaitReleaserIdle(ct));
                    res = CacheDump(cache);
                    break;
                }
                case "sync":
                case "syncall":
                {
                    bool all = a[0] == "syncall";
                    int k = all ? 1 : 3;
                    var wr = new Writer((int)U(a[k + 1]), U(a[k + 2]));
                    Errno err = all
                        ? FsutilPkg.SyncDirtyAll(ctx, cache, dirty, U(a[k]), mf!, wr.WriteAt)
                        : FsutilPkg.SyncDirty(ctx, new MappableRange(U(a[1]), U(a[2])), cache, dirty, U(a[k]), mf!, wr.WriteAt);
                    res = $"{E(err)} {Calls(wr.Calls)} {DirtyDump(dirty)}";
                    break;
                }
                case "dropall":
                {
                    ulong n = cache.DropAll(mf!);
                    dirty.RemoveAllAndAccount();
                    Assert.Equal(Errno.NOERRNO, mf!.WaitReleaserIdle(ct));
                    res = S(n);
                    break;
                }
                default:
                    throw new InvalidDataException(line);
            }
            Assert.Equal(Errno.NOERRNO, mf!.WaitReleaserIdle(ct));
            (ulong d1, ulong wb1) = UsagePkg.DirtyMemoryAccounting.Copy();
            AllocationStats st = mf!.AllocationStats();
            Assert.Equal(line, $"{op} => {res} ; {Delta(d0, d1)} {Delta(wb0, wb1)} ; {PgallocGoldenTests.Acct(acct!)} ; {S(st.AllocatedBytes)}");
        }
        Finish();
    }

    private static string Catch(Action f)
    {
        try
        {
            f();
            return "ok";
        }
        catch (InvalidOperationException e)
        {
            return "panic " + e.Message;
        }
    }

    private static int Memfd(ulong size)
    {
        Assert.Equal(Errno.NOERRNO, MemutilPkg.CreateMemFD("sentryfsutil-mmap", 0, out long fd));
        byte[] buf = new byte[size];
        for (int i = 0; i < buf.Length; i++)
        {
            buf[i] = SfByte((ulong)i, 7);
        }
        Assert.Equal((long)size, Posix.Pwrite((int)fd, buf, 0));
        return (int)fd;
    }

    private static string MapOp(IFile f, int memfd, FileRange fr, bool write, byte seed)
    {
        Errno err = f.MapInternal(fr, write ? AccessType.ReadWrite : AccessType.ReadOnly, out BlockSeq ims);
        if (err != Errno.NOERRNO)
        {
            return "err " + E(err);
        }
        if (ims.NumBytes != fr.Length())
        {
            return "short " + S(ims.NumBytes);
        }
        if (write)
        {
            byte[] buf = new byte[fr.Length()];
            for (int i = 0; i < buf.Length; i++)
            {
                buf[i] = SfByte(fr.Start + (ulong)i, seed);
            }
            err = BlockSeq.CopySeq(ims, SeqOf(buf), out _);
            if (err != Errno.NOERRNO)
            {
                return "err " + E(err);
            }
        }
        uint mapped = TcpTests.Fnv(ReadSeq(ims));
        byte[] file = new byte[fr.Length()];
        long r = Posix.Pread(memfd, file, (long)fr.Start);
        if (r < 0)
        {
            return "err " + E(HostErrno.FromResult(r));
        }
        return $"{H(mapped)} {H(TcpTests.Fnv(file))}";
    }

    private static string CachedState(MmapCachedFile f)
    {
        List<string> refs = [.. (f.RefsForTest() ?? []).Select(kv => $"{S(kv.Key)}:{kv.Value.ToString(CultureInfo.InvariantCulture)}")];
        refs.Sort(StringComparer.Ordinal);
        return $"refs=[{string.Join(",", refs)}] maps={f.MappingCountForTest()} old={f.OldMappingCountForTest()} released={B(f.MappableReleasedForTest())} acct={FrameDump(f.MemAcctForTest())} mapped={Mapped(UsagePkg.MemoryAccounting!)}";
    }

    private static string PreciseState(MmapPreciseFile f)
    {
        var parts = new List<string>();
        for (var seg = f.RefsForTest().FirstSegment(); seg.Ok; seg = seg.NextSegment())
        {
            parts.Add($"{S(seg.Start)}-{S(seg.End)}:{S(seg.Value)}");
        }
        return $"refs=[{string.Join(",", parts)}] released={B(f.MappableReleasedForTest())}";
    }

    private static AddrRange MapAR(FileRange fr) => new(0x10000, 0x10000 + fr.Length());

    [Fact]
    public void MmapFilesMatchGo()
    {
        if (!OperatingSystem.IsLinux() || Pg != 4096 || HostArch.HugePageSize != 2 << 20)
        {
            return;
        }
        string[] lines = Golden.Lines("sentryfsutil", "mmapfile.txt");
        MemoryLocked? saved = UsagePkg.MemoryAccounting;
        try
        {
            int li = 0;
            while (li < lines.Length)
            {
                string head = lines[li++];
                if (head == "refs")
                {
                    int closes = 0;
                    var f = new MmapFileRefs { Closer = () => { closes++; return Errno.NOERRNO; } };
                    while (li < lines.Length && !IsHeader(lines[li]))
                    {
                        string line = lines[li++];
                        (string op, string _) = Split(line);
                        string[] a = op.Split(' ');
                        string res = a[0] switch
                        {
                            "inc" => Catch(() => f.IncRef(new FileRange(0, U(a[1])), 0)),
                            "dec" => Catch(() => f.DecRef(new FileRange(U(a[1]), U(a[2])))),
                            _ => Catch(f.MappableRelease),
                        };
                        Assert.Equal(line, $"{op} => {res} {closes.ToString(CultureInfo.InvariantCulture)}");
                    }
                }
                else if (head.StartsWith("nointernal =>", StringComparison.Ordinal))
                {
                    int fd = Memfd(Pg);
                    var f = new MmapNoInternalFile();
                    f.SetFD(fd);
                    f.Closer = f.Close;
                    Errno err = f.MapInternal(new FileRange(0, Pg), AccessType.ReadOnly, out _);
                    Errno derr = f.DataFD(new FileRange(0, Pg), out long dfd);
                    Assert.Equal(head, $"nointernal => {E(err)} {B(dfd == fd)} {E(derr)} {B(f.FD() == fd)}");
                    f.IncRef(new FileRange(0, Pg), 0);
                    f.MappableRelease();
                    bool open = f.FD() >= 0;
                    f.DecRef(new FileRange(0, Pg));
                    Assert.Equal(lines[li++], $"nointernal release => {B(open)} {B(f.FD() >= 0)}");
                }
                else
                {
                    Assert.True(head is "cached" or "precise", head);
                    li = RunMmapScript(lines, li, head == "cached");
                }
            }
        }
        finally
        {
            // Never null: kernelsave scenarios account host file pmas on other threads.
            UsagePkg.MemoryAccounting = saved ?? MemoryLocked.NewMemoryLocked();
        }
    }

    private static bool IsHeader(string line) => line is "cached" or "precise" or "refs" || line.StartsWith("nointernal", StringComparison.Ordinal);

    private static int RunMmapScript(string[] lines, int li, bool cached)
    {
        ulong chunk = HostArch.HugePageSize;
        ulong size = 4 * chunk;
        UsagePkg.MemoryAccounting = MemoryLocked.NewMemoryLocked();
        int memfd = Memfd(size);
        int fd = Posix.Dup(memfd);
        var cf = new MmapCachedFile();
        var pf = new MmapPreciseFile();
        IMmapFile f = cached ? cf : pf;
        f.SetFD(fd);
        string State() => $"{(cached ? CachedState(cf) : PreciseState(pf))} fd={B(f.FD() >= 0)}";
        var held = new List<FileRange>();
        var mapsHeld = new List<FileRange>();
        bool released = false;
        while (true)
        {
            string line = lines[li++];
            (string op, string want) = Split(line);
            string[] a = op.Split(' ');
            if (a[0] == "end")
            {
                if (!released)
                {
                    f.MappableRelease();
                }
                foreach (FileRange fr in held)
                {
                    f.DecRef(fr);
                }
                foreach (FileRange fr in mapsHeld)
                {
                    cf.RemoveMapping(MapAR(fr), fr.Start);
                }
                Assert.Equal(line, $"end => {State()}");
                Posix.Close(memfd);
                return li;
            }
            string res = "ok";
            switch (a[0])
            {
                case "inc":
                {
                    var fr = new FileRange(U(a[1]), U(a[2]));
                    f.IncRef(fr, (uint)U(a[3]));
                    held.Add(fr);
                    break;
                }
                case "addmap":
                {
                    var fr = new FileRange(U(a[1]), U(a[2]));
                    cf.AddMapping(MapAR(fr), fr.Start);
                    mapsHeld.Add(fr);
                    break;
                }
                case "dec":
                {
                    var fr = new FileRange(U(a[1]), U(a[2]));
                    Assert.True(held.Remove(fr));
                    f.DecRef(fr);
                    break;
                }
                case "removemap":
                {
                    var fr = new FileRange(U(a[1]), U(a[2]));
                    Assert.True(mapsHeld.Remove(fr));
                    cf.RemoveMapping(MapAR(fr), fr.Start);
                    break;
                }
                case "map":
                    res = MapOp(f, memfd, new FileRange(U(a[1]), U(a[2])), a[3] == "true", (byte)U(a[4]));
                    break;
                case "regen":
                {
                    bool fail = a[1] == "true";
                    int newFD = Posix.Dup(memfd);
                    Errno err = cf.RegenerateMappings(newFD, () => fail ? Errno.EIO : HostErrno.FromResult(Posix.Dup2(newFD, (int)cf.FD())));
                    Posix.Close(newFD);
                    res = E(err);
                    break;
                }
                case "release":
                    f.MappableRelease();
                    released = true;
                    break;
                case "state":
                    break;
                default:
                    throw new InvalidDataException(line);
            }
            Assert.Equal(line, $"{op} => {res} ; {State()}");
        }
    }

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        var dirty = new DirtySet();
        var frames = new FrameRefSet();
        MemoryLocked? saved = UsagePkg.MemoryAccounting;
        UsagePkg.MemoryAccounting = MemoryLocked.NewMemoryLocked();
        try
        {
            void Cycle()
            {
                for (ulong i = 0; i < 2; i++)
                {
                    dirty.MarkDirty(new MappableRange(i * Pg * 4, (i * 4 + 2) * Pg));
                    frames.IncRefAndAccount(new FileRange(i * Pg * 4, (i * 4 + 2) * Pg), 1);
                }
                for (ulong i = 0; i < 2; i++)
                {
                    dirty.KeepDirty(new MappableRange(i * Pg * 4, (i * 4 + 1) * Pg));
                    dirty.AllowClean(new MappableRange(i * Pg * 4, (i * 4 + 1) * Pg));
                    dirty.MarkClean(new MappableRange(i * Pg * 4, (i * 4 + 2) * Pg));
                    frames.DecRefAndAccount(new FileRange(i * Pg * 4, (i * 4 + 2) * Pg));
                }
            }
            // Two segments fit in the root node, so the B-tree never grows.
            // Warm up first.
            long allocated = Alloc.Min(() =>
            {
                for (int k = 0; k < 20; k++)
                {
                    Cycle();
                }
            });
            Assert.True(allocated == 0, $"allocated {allocated} bytes");
        }
        finally
        {
            // Never null: kernelsave scenarios account host file pmas on other threads.
            UsagePkg.MemoryAccounting = saved ?? MemoryLocked.NewMemoryLocked();
        }
    }

    [Fact]
    public void CachedFileMapInternalDoesNotAllocate()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        MemoryLocked? saved = UsagePkg.MemoryAccounting;
        UsagePkg.MemoryAccounting = MemoryLocked.NewMemoryLocked();
        int memfd = Memfd(HostArch.HugePageSize);
        var f = new MmapCachedFile();
        f.SetFD(Posix.Dup(memfd));
        try
        {
            var fr = new FileRange(Pg, 3 * Pg);
            f.IncRef(fr, 0);
            Assert.Equal(Errno.NOERRNO, f.MapInternal(fr, AccessType.ReadOnly, out _));
            long allocated = Alloc.Min(() =>
            {
                for (int k = 0; k < 1000; k++)
                {
                    f.MapInternal(fr, AccessType.ReadOnly, out _);
                }
            });
            Assert.True(allocated == 0, $"allocated {allocated} bytes");
            f.MappableRelease();
            f.DecRef(fr);
            Assert.True(f.FD() < 0);
        }
        finally
        {
            Posix.Close(memfd);
            // Never null: kernelsave scenarios account host file pmas on other threads.
            UsagePkg.MemoryAccounting = saved ?? MemoryLocked.NewMemoryLocked();
        }
    }
}
