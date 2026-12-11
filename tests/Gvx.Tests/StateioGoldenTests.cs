// Replays tests/golden/stateio (oracle/golden_stateio.go) against the port of
// pkg/sentry/state/stateio.

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.State.Stateio;

namespace Gvx.Tests;

public sealed class StateioGoldenTests
{
    private const int Slot = 1 << 16;

    private static string Err(Errno e) => e switch
    {
        Errno.NOERRNO => "nil",
        GoErr.EOF => "EOF",
        GoErr.ShortWrite => "shortwrite",
        _ when e.IsSentinel() => "other",
        _ => ((int)e).ToString(CultureInfo.InvariantCulture),
    };

    private static string Sum(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(SHA256.HashData(b)[..8]);

    internal static byte FileByte(int i) => (byte)(i * 13 + (i >> 9) + 5);

    internal static byte FakeByte(int i) => (byte)(i * 7 + (i >> 8) + 1);

    private static byte SrcByte(int id, int i) => (byte)(id * 31 + i * 3 + (i >> 10));

    private static long L(string s) => long.Parse(s, CultureInfo.InvariantCulture);

    private static int I(string s) => int.Parse(s, CultureInfo.InvariantCulture);

    private static int[] Ints(string s) => s.Split(',').Select(I).ToArray();

    /// <summary>The oracle's stateioFakeReader.</summary>
    internal sealed class FakeReader(int length, int errAt, ulong maxRead, int maxPar, int batch) : IAsyncReader
    {
        private readonly List<Completion> _pending = [];
        public readonly List<string> Log = [];

        public Errno Close() => Errno.NOERRNO;

        public ulong MaxReadBytes() => maxRead;

        public int MaxRanges() => 1;

        public int MaxParallel() => maxPar;

        public bool NeedRegisterDestinationFD() => false;

        public Errno RegisterDestinationFD(int fd, ulong size, ClientFileRangeSetting[]? settings, out object? df) =>
            NoRegisterClientFD.Register(out df);

        public void AddRead(int id, long off, object? dstFile, FileRange fr, Iovec dst)
        {
            Log.Add($"add:{id}:{off}:{fr.Start}:{dst.Len}");
            Span<byte> d = HostMemory.Span(dst.Base, (int)dst.Len);
            int n = 0;
            Errno err = Errno.NOERRNO;
            while (n < d.Length)
            {
                int p = (int)off + n;
                if (errAt >= 0 && p >= errAt)
                {
                    err = Errno.EIO;
                    break;
                }
                if (p >= length)
                {
                    err = GoErr.EOF;
                    break;
                }
                d[n] = FakeByte(p);
                n++;
            }
            _pending.Add(new Completion(id, (ulong)n, err));
        }

        public void AddReadv(int id, long off, ulong total, object? dstFile, FileRange[]? dstFRs, Iovec[] dstMaps) =>
            throw new NotSupportedException();

        public Errno Wait(List<Completion> cs, int minCompletions) => FakeWait(_pending, Log, cs, minCompletions, batch);

        public string Flush() => Drain(Log);
    }

    /// <summary>The oracle's stateioFakeWriter.</summary>
    private sealed class FakeWriter(ulong maxWrite, int maxPar, int failAt, int batch) : IAsyncWriter
    {
        private readonly List<Completion> _pending = [];
        public readonly List<string> Log = [];
        public readonly List<byte> Written = [];

        public Errno Close() => Errno.NOERRNO;

        public ulong MaxWriteBytes() => maxWrite;

        public int MaxRanges() => 1;

        public int MaxParallel() => maxPar;

        public bool NeedRegisterSourceFD() => false;

        public Errno RegisterSourceFD(int fd, ulong size, ClientFileRangeSetting[]? settings, out object? sf) =>
            NoRegisterClientFD.Register(out sf);

        public void Reserve(ulong n) => Log.Add($"reserve:{n}");

        public Errno Finalize()
        {
            Log.Add("finalize");
            return Errno.NOERRNO;
        }

        public void AddWrite(int id, object? srcFile, FileRange fr, Iovec src)
        {
            Log.Add($"add:{id}:{fr.Start}:{src.Len}");
            int n = (int)src.Len;
            Errno err = Errno.NOERRNO;
            int room = failAt - Written.Count;
            if (n > room)
            {
                n = Math.Max(room, 0);
                err = Errno.ENOSPC;
            }
            Written.AddRange(HostMemory.Span(src.Base, n).ToArray());
            _pending.Add(new Completion(id, (ulong)n, err));
        }

        public void AddWritev(int id, ulong total, object? srcFile, FileRange[]? srcFRs, Iovec[] srcMaps) =>
            throw new NotSupportedException();

        public Errno Wait(List<Completion> cs, int minCompletions) => FakeWait(_pending, Log, cs, minCompletions, batch);

        public string Flush() => Drain(Log);
    }

    /// <summary>The oracle's stateioLogWriter.</summary>
    private sealed class LogWriter(FDWriter w) : IAsyncWriter
    {
        public readonly List<string> Log = [];

        public Errno Close() => w.Close();

        public ulong MaxWriteBytes() => w.MaxWriteBytes();

        public int MaxRanges() => w.MaxRanges();

        public int MaxParallel() => w.MaxParallel();

        public bool NeedRegisterSourceFD() => w.NeedRegisterSourceFD();

        public Errno RegisterSourceFD(int fd, ulong size, ClientFileRangeSetting[]? settings, out object? sf) =>
            w.RegisterSourceFD(fd, size, settings, out sf);

        public void AddWrite(int id, object? srcFile, FileRange fr, Iovec src)
        {
            Log.Add($"{id}:{fr.Start}:{src.Len}");
            w.AddWrite(id, srcFile, fr, src);
        }

        public void AddWritev(int id, ulong total, object? srcFile, FileRange[]? srcFRs, Iovec[] srcMaps) =>
            w.AddWritev(id, total, srcFile, srcFRs, srcMaps);

        public Errno Wait(List<Completion> cs, int minCompletions) => w.Wait(cs, minCompletions);

        public void Reserve(ulong n) => w.Reserve(n);

        public Errno Finalize() => w.Finalize();
    }

    private static Errno FakeWait(List<Completion> pending, List<string> log, List<Completion> cs, int min, int batch)
    {
        int k = Math.Max(min, Math.Min(batch, pending.Count));
        log.Add($"wait:{min}:{string.Join('/', pending.Take(k).Select(c => c.ID))}");
        cs.AddRange(pending.Take(k));
        pending.RemoveRange(0, k);
        return Errno.NOERRNO;
    }

    private static string Drain(List<string> log)
    {
        string s = string.Join(',', log);
        log.Clear();
        return s.Length == 0 ? "-" : s;
    }

    private static int Open(string path, string mode)
    {
        int flags = mode switch
        {
            "ro" => 0,
            "wo" => 1,
            "bad" => -1,
            _ => 2,
        };
        if (flags < 0)
        {
            return -1;
        }
        int fd = Posix.Open(Encoding.UTF8.GetBytes(path + "\0"), flags | 0x80000, 0);
        Assert.True(fd >= 0, $"open {path}: {fd}");
        return fd;
    }

    private static string FileState(string path)
    {
        byte[] b = File.ReadAllBytes(path);
        return $"{b.Length}:{Sum(b)}";
    }

    private static Iovec[] Iovecs(HostBuffer hb, int off, int[] lens)
    {
        var iovs = new Iovec[lens.Length];
        int p = off;
        for (int i = 0; i < lens.Length; i++)
        {
            iovs[i] = new Iovec { Base = hb.Address + p, Len = (ulong)lens[i] };
            p += lens[i];
        }
        return iovs;
    }

    [Fact]
    public void MatchesGoVectors()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "golden data comes from Linux file I/O");
        string tmp = Directory.CreateTempSubdirectory("gvx-stateio-").FullName;
        try
        {
            Replay(tmp);
        }
        finally
        {
            Directory.Delete(tmp, true);
        }
    }

    private static void Replay(string tmp)
    {
        int fileN = 0;
        string path = "";
        FakeReader? freader = null;
        FakeWriter? fwriter = null;
        BufReader? br = null;
        BufWriter? bw = null;
        LogWriter? lw = null;
        FDReader? fdr = null;
        FDWriter? fdw = null;
        HostBuffer? buf = null;
        int k = 0;
        int pos = 0;
        int wbatch = 0;
        using HostBuffer dropBase = HostBuffer.Allocate(1 << 16);
        int lineNo = 0;
        foreach (string line in Golden.Lines("stateio", "vectors.txt"))
        {
            lineNo++;
            int sep = line.IndexOf(" => ", StringComparison.Ordinal);
            string cmd = line[..sep];
            string want = line[(sep + 4)..];
            string[] f = cmd.Split(' ');
            string got;
            switch (f[0])
            {
                case "params":
                {
                    var fake = new FakeReader(0, -1, (ulong)L(f[1]), I(f[2]), 1 << 30);
                    BufReader r = BufReader.New(fake, L(f[3]));
                    Errno e = r.Read(new byte[1], out _);
                    Assert.Equal(GoErr.EOF, e);
                    int chunk = 0, n = 0;
                    foreach (string l in fake.Log.Where(l => l.StartsWith("add:", StringComparison.Ordinal)))
                    {
                        chunk = I(l.Split(':')[4]);
                        n++;
                    }
                    r.Close();
                    got = $"chunk={chunk} n={n}";
                    break;
                }
                case "freader":
                    freader = new FakeReader(I(f[1]), I(f[2]), (ulong)L(f[3]), I(f[4]), I(f[6]));
                    br = BufReader.New(freader, L(f[5]));
                    got = "ok";
                    break;
                case "fread":
                case "br":
                {
                    var b = new byte[I(f[1])];
                    Errno e = br!.Read(b, out int n);
                    got = $"n={n} err={Err(e)} data={Sum(b.AsSpan(0, n))}";
                    if (f[0] == "fread")
                    {
                        got += $" log={freader!.Flush()}";
                    }
                    break;
                }
                case "fclose":
                case "brclose":
                    got = Err(br!.Close());
                    break;
                case "file":
                {
                    fileN++;
                    path = Path.Combine(tmp, $"f{fileN}");
                    var b = new byte[I(f[1])];
                    for (int i = 0; i < b.Length; i++)
                    {
                        b[i] = FileByte(i);
                    }
                    File.WriteAllBytes(path, b);
                    got = "ok";
                    break;
                }
                case "fdreader":
                    fdr = new FDReader(Open(path, f[4]), (ulong)L(f[1]), I(f[2]), I(f[3]));
                    buf?.Dispose();
                    buf = HostBuffer.Allocate((ulong)(fdr.MaxParallel() * Slot));
                    buf.Span(0, (int)buf.Length).Clear();
                    k = 0;
                    got = $"maxread={fdr.MaxReadBytes()} ranges={fdr.MaxRanges()} par={fdr.MaxParallel()} reg={(fdr.NeedRegisterDestinationFD() ? "true" : "false")}";
                    break;
                case "fdr":
                {
                    int id = I(f[1]);
                    if (f[2] == "r")
                    {
                        fdr!.AddRead(id, L(f[3]), null, default, new Iovec { Base = buf!.Address + id * Slot, Len = (ulong)L(f[4]) });
                    }
                    else
                    {
                        int[] lens = Ints(f[4]);
                        fdr!.AddReadv(id, L(f[3]), (ulong)lens.Sum(), null, null, Iovecs(buf!, id * Slot, lens));
                    }
                    k++;
                    got = "ok";
                    break;
                }
                case "fdwait":
                case "fdwwait":
                {
                    var cs = new List<Completion>();
                    Errno e = f[0] == "fdwait" ? fdr!.Wait(cs, k) : fdw!.Wait(cs, k);
                    Assert.Equal(k, cs.Count);
                    string res = string.Join(',', cs.OrderBy(c => c.ID).Select(c => $"{c.ID}:{c.N}:{Err(c.Err)}"));
                    got = f[0] == "fdwait"
                        ? $"{Err(e)} {res} data={Sum(buf!.Span(0, (int)buf.Length))}"
                        : $"{Err(e)} {res} file={FileState(path)}";
                    if (f[0] == "fdwait")
                    {
                        buf!.Span(0, (int)buf.Length).Clear();
                    }
                    else
                    {
                        wbatch++;
                    }
                    k = 0;
                    break;
                }
                case "fdclose":
                    got = Err(fdr!.Close());
                    break;
                case "bufreader":
                    br = BufReader.New(new FDReader(Open(path, "ro"), (ulong)L(f[2]), 1, I(f[3])), L(f[1]));
                    got = "ok";
                    break;
                case "fdwriter":
                    fdw = new FDWriter(Open(path, f[4]), (ulong)L(f[1]), I(f[2]), I(f[3]));
                    buf?.Dispose();
                    buf = HostBuffer.Allocate((ulong)(fdw.MaxParallel() * Slot));
                    k = 0;
                    wbatch = 0;
                    got = $"maxwrite={fdw.MaxWriteBytes()} ranges={fdw.MaxRanges()} par={fdw.MaxParallel()} reg={(fdw.NeedRegisterSourceFD() ? "true" : "false")}";
                    break;
                case "reserve":
                    fdw!.Reserve((ulong)L(f[1]));
                    got = "ok";
                    break;
                case "fdw":
                {
                    int id = I(f[1]);
                    // The oracle varies the data pattern by batch number.
                    int batch = wbatch;
                    int[] lens = f[2] == "w" ? [I(f[3])] : Ints(f[3]);
                    int total = lens.Sum();
                    Span<byte> s = buf!.Span((ulong)(id * Slot), total);
                    for (int i = 0; i < total; i++)
                    {
                        s[i] = SrcByte(id + batch * 8, i);
                    }
                    if (f[2] == "w")
                    {
                        fdw!.AddWrite(id, null, default, new Iovec { Base = buf.Address + id * Slot, Len = (ulong)total });
                    }
                    else
                    {
                        fdw!.AddWritev(id, (ulong)total, null, null, Iovecs(buf, id * Slot, lens));
                    }
                    k++;
                    got = "ok";
                    break;
                }
                case "fdwfinalize":
                    got = Err(fdw!.Finalize());
                    break;
                case "fdwclose":
                    got = Err(fdw!.Close());
                    break;
                case "bufwriter":
                    lw = new LogWriter(new FDWriter(Open(path, "rw"), (ulong)L(f[2]), 1, I(f[3])));
                    bw = BufWriter.New(lw, L(f[1]));
                    pos = 0;
                    got = "ok";
                    break;
                case "fwriter":
                    fwriter = new FakeWriter((ulong)L(f[1]), I(f[2]), I(f[4]), I(f[5]));
                    bw = BufWriter.New(fwriter, L(f[3]));
                    pos = 0;
                    got = "ok";
                    break;
                case "bw":
                case "fw":
                {
                    var b = new byte[I(f[1])];
                    for (int i = 0; i < b.Length; i++)
                    {
                        b[i] = FakeByte(pos + i);
                    }
                    Errno e = bw!.Write(b, out int n);
                    pos += n;
                    got = $"n={n} err={Err(e)}";
                    if (f[0] == "fw")
                    {
                        got += $" log={fwriter!.Flush()}";
                    }
                    break;
                }
                case "bwclose":
                    got = $"{Err(bw!.Close())} file={FileState(path)} adds={string.Join(',', lw!.Log)}";
                    break;
                case "fwclose":
                {
                    Errno e = bw!.Close();
                    byte[] w = fwriter!.Written.ToArray();
                    got = $"{Err(e)} written={w.Length}:{Sum(w)} log={fwriter.Flush()}";
                    break;
                }
                case "drop":
                    got = Drop(dropBase, f[1], (ulong)L(f[2]));
                    break;
                case "pages":
                {
                    FDReader r = PagesFile.NewFDReaderDefault(Open(path, "ro"), I(f[1]));
                    got = $"maxread={r.MaxReadBytes()} ranges={r.MaxRanges()} par={r.MaxParallel()}";
                    r.Close();
                    break;
                }
                case "pagesr":
                {
                    FDReader r = PagesFile.NewFDReader(Open(path, "ro"), (ulong)L(f[1]), I(f[2]));
                    got = $"maxread={r.MaxReadBytes()} ranges={r.MaxRanges()} par={r.MaxParallel()}";
                    r.Close();
                    break;
                }
                case "pagesw":
                case "pageswn":
                {
                    FDWriter w = f[0] == "pagesw"
                        ? PagesFile.NewFDWriterDefault(Open(path, "rw"))
                        : PagesFile.NewFDWriter(Open(path, "rw"), (ulong)L(f[1]), I(f[2]));
                    got = $"maxwrite={w.MaxWriteBytes()} ranges={w.MaxRanges()} par={w.MaxParallel()}";
                    w.Close();
                    break;
                }
                default:
                    throw new InvalidOperationException($"unknown command {f[0]}");
            }
            Assert.True(want == got, $"line {lineNo}: {cmd}\nwant {want}\ngot  {got}");
        }
        buf?.Dispose();
    }

    private static string Drop(HostBuffer b, string lensArg, ulong n)
    {
        LocalClientRanges lcr;
        if (lensArg.StartsWith('m'))
        {
            lcr = Stateio.LocalClientMapping(new Iovec { Base = b.Address + 100, Len = (ulong)L(lensArg[1..]) });
        }
        else
        {
            lcr = Stateio.LocalClientMappings(Iovecs(b, 100, Ints(lensArg)));
        }
        LocalClientRanges r = lcr.DropFirst(n);
        if (r.HasMapping)
        {
            return $"mapping {r.Mapping.Base - b.Address}:{r.Mapping.Len}";
        }
        if (r.Iovecs is null)
        {
            return "none";
        }
        return "iovecs " + string.Join(',', r.Iovecs.Select(v => $"{v.Base - b.Address}:{v.Len}"));
    }
}
