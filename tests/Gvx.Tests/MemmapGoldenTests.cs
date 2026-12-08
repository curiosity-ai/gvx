using System.Globalization;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/memmap (oracle/golden_memmap.go).</summary>
public sealed class MemmapGoldenTests
{
    private sealed class LogSpace(int id, List<string> log) : IMappingSpace
    {
        public void Invalidate(AddrRange ar, InvalidateOpts opts) =>
            log.Add($"{id}{ar}{(opts.InvalidatePrivate ? "true" : "false")}");
    }

    private sealed class NamedFile(string name) : IFile
    {
        public override string ToString() => name;

        public void IncRef(FileRange fr, uint memCgID)
        {
        }

        public void DecRef(FileRange fr)
        {
        }

        public Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs)
        {
            bs = default;
            return Errno.NOERRNO;
        }

        public MemoryType MemoryType() => Memmap.DefaultMemoryType();

        public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => Memmap.NoBufferedIOFallback(out n);

        public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => Memmap.NoBufferedIOFallback(out n);

        public Errno DataFD(FileRange fr, out long fd)
        {
            fd = -1;
            return Errno.NOERRNO;
        }

        public long FD() => -1;
    }

    private static ulong U(string s) => ulong.Parse(s, CultureInfo.InvariantCulture);

    private static bool B(string s) => s == "true";

    private static AccessType At(string s) => new(s[0] == 'r', s[1] == 'w', s[2] == 'x');

    private static string Ranges(List<MappableRange> rs) => rs.Count == 0 ? "-" : string.Join(' ', rs);

    private static string Dump(MappingSet s, Dictionary<IMappingSpace, int> ids)
    {
        var segs = new List<string>();
        for (var seg = s.FirstSegment(); seg.Ok; seg = seg.NextSegment())
        {
            List<string> ms = [.. seg.Value!.Select(m => $"{ids[m.MappingSpace]}@{m.AddrRange}{(m.Writable ? "w" : "r")}")];
            ms.Sort(StringComparer.Ordinal);
            segs.Add($"{(MappableRange)seg.Range}{{{string.Join(' ', ms)}}}");
        }
        return segs.Count == 0 ? "empty" : string.Join(' ', segs);
    }

    [Fact]
    public void MappingSetMatchesGo()
    {
        MappingSet? s = null;
        List<string> log = [];
        List<IMappingSpace> spaces = [];
        Dictionary<IMappingSpace, int> ids = [];
        IMappingSpace Space(string id)
        {
            int i = int.Parse(id, CultureInfo.InvariantCulture);
            if (i == spaces.Count)
            {
                var sp = new LogSpace(i, log);
                spaces.Add(sp);
                ids[sp] = i;
            }
            return spaces[i];
        }
        string Flush()
        {
            log.Sort(StringComparer.Ordinal);
            string o = log.Count == 0 ? "-" : string.Join(' ', log);
            log.Clear();
            return o;
        }
        int n = 0;
        foreach (string line in Golden.Lines("memmap", "mappings.txt"))
        {
            if (line == "new")
            {
                s = new MappingSet();
                spaces.Clear();
                ids.Clear();
                continue;
            }
            int sep = line.IndexOf(" => ", StringComparison.Ordinal);
            string want = line[(sep + 4)..];
            string[] f = line[..sep].Split(' ');
            string got = f[0] switch
            {
                "add" => Ranges(s!.AddMapping(Space(f[1]), new AddrRange(U(f[2]), U(f[3])), U(f[4]), B(f[5]))),
                "remove" => Ranges(s!.RemoveMapping(Space(f[1]), new AddrRange(U(f[2]), U(f[3])), U(f[4]), B(f[5]))),
                "inv" => Do(() => s!.Invalidate(new MappableRange(U(f[1]), U(f[2])), new InvalidateOpts(B(f[3]))), Flush),
                "invall" => Do(() => s!.InvalidateAll(new InvalidateOpts(B(f[1]))), Flush),
                "dump" => Dump(s!, ids),
                _ => throw new FormatException(f[0]),
            };
            if (got != want)
            {
                Assert.Fail($"line {n}: {line[..sep]}\n got: {got}\nwant: {want}");
            }
            n++;
        }
        Assert.True(n > 6000);
    }

    private static string Do(Action a, Func<string> result)
    {
        a();
        return result();
    }

    [Fact]
    public void CheckTranslateResultMatchesGo()
    {
        var files = new Dictionary<string, IFile> { ["f0"] = new NamedFile("f0"), ["f1"] = new NamedFile("f1") };
        int n = 0;
        foreach (string line in Golden.Lines("memmap", "translate.txt"))
        {
            int sep = line.IndexOf(" => ", StringComparison.Ordinal);
            string want = line[(sep + 4)..];
            string[] f = line[..sep].Split(' ');
            var req = new MappableRange(U(f[1]), U(f[2]));
            var opt = new MappableRange(U(f[3]), U(f[4]));
            AccessType at = At(f[5]);
            Errno terr = B(f[6]) ? Errno.EINVAL : Errno.NOERRNO;
            Translation[] ts = f[7] == "-" ? [] : [.. f[7].Split(',').Select(t => t.Split(':')).Select(p =>
                new Translation(new MappableRange(U(p[0]), U(p[1])), p[2] == "-" ? null : files[p[2]], U(p[3]), At(p[4])))];
            string got;
            try
            {
                got = Memmap.CheckTranslateResult(req, opt, at, ts, terr) is { } err ? "err " + err : "ok";
            }
            catch (InvalidOperationException e)
            {
                got = "panic " + e.Message;
            }
            if (got != want)
            {
                Assert.Fail($"line {n}: {line[..sep]}\n got: {got}\nwant: {want}");
            }
            n++;
        }
        Assert.Equal(3000, n);
    }

    [Fact]
    public void RangeStrings()
    {
        Assert.Equal("[0x0, 0x1000)", new FileRange(0, 0x1000).ToString());
        Assert.Equal(new FileRange(0x2000, 0x3000), new Translation(new MappableRange(0x5000, 0x6000), null, 0x2000, AccessType.ReadOnly).FileRange());
        Assert.Equal("hostarch.AddrRange{Start:0x0, End:0x2000}", new MappingOfRange(null!, new AddrRange(0, 0x2000), true).ToString());
        Assert.Equal(
            "memmap.File.MapInternal() is unsupported, fall back to buffered R/W for internally-mapped I/O",
            Memmap.BufferedIOFallback.Message());
        Assert.Equal("BusError: no such device", Memmap.BusErrorText(Errno.ENODEV));
    }

    [Fact]
    public void FindAndIsolateDoNotAllocate()
    {
        var s = new MappingSet();
        var ms = new LogSpace(0, []);
        for (ulong i = 0; i < 64; i++)
        {
            s.AddMapping(ms, new AddrRange(i * 0x10000, (i * 0x10000) + 0x4000), i * 0x8000, true);
        }
        ulong sum = 0;
        for (int round = 0; round < 2; round++)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (ulong i = 0; i < 64 * 8; i++)
            {
                var (seg, gap) = s.Find(i * 0x1000);
                sum += seg.Ok ? seg.Start : gap.End;
                // Isolating a segment that already lies inside the range does not split.
                if (seg.Ok)
                {
                    sum += s.Isolate(seg, new Gvx.Segment.Range<ulong>(seg.Start, seg.End)).End;
                }
            }
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            if (round == 1)
            {
                Assert.Equal(0, allocated);
            }
        }
        Assert.NotEqual(0UL, sum);
    }
}
