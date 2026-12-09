// Differential tests for runsc/checkpointgofer and runsc/checkpointgofer/gcs
// against tests/golden/gcs (oracle/golden_gcs.go, oracle/gcsshadow).
//
// The Go oracle drives the real gcs package over the real storage client
// against a fake GCS server. These tests replay each scenario with the C#
// port over GcsFake, the C# twin of the fake, and compare every line: the
// results, each request the client sent (sorted per step), and the objects
// left behind. GoferMatchesGo also compares the urpc conversation of the
// stateipc client with the checkpoint gofer's server stack.

using System.Runtime.InteropServices;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Runsc.Checkpointgofer;
using Gvx.Runsc.Checkpointgofer.Gcs;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.State.Stateio;
using Gvx.Sentry.State.Stateipc;
using UnetSocket = Gvx.Unet.Socket;
using UrpcClient = Gvx.Urpc.Client;
using UrpcServer = Gvx.Urpc.Server;

namespace Gvx.Tests;

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class GcsCollection
{
    public const string Name = "gcs";
}

[Collection(GcsCollection.Name)]
public sealed class GcsGoldenTests
{
    private const string Host = "http://gcs.test";

    private static Dictionary<string, List<string>> Scenarios(string file)
    {
        var r = new Dictionary<string, List<string>>();
        List<string>? cur = null;
        foreach (string l in Golden.Lines("gcs", file))
        {
            if (l.StartsWith("== ", StringComparison.Ordinal))
            {
                r[l[3..]] = cur = [];
            }
            else
            {
                cur!.Add(l);
            }
        }
        return r;
    }

    public static TheoryData<string> ScenarioNames()
    {
        var d = new TheoryData<string>();
        foreach (string l in Golden.Lines("gcs", "gcs.txt").Where(l => l.StartsWith("== ", StringComparison.Ordinal)))
        {
            d.Add(l[3..]);
        }
        return d;
    }

    // Go: pattern.
    private static byte[] Pattern(int seed, int n)
    {
        byte[] b = GC.AllocateArray<byte>(n, pinned: true);
        for (int i = 0; i < n; i++)
        {
            b[i] = (byte)(seed * 31 + i * 7 + i / 251);
        }
        return b;
    }

    private static Iovec Iov(byte[] b, int off = 0, int len = -1) =>
        new() { Base = Marshal.UnsafeAddrOfPinnedArrayElement(b, off), Len = (ulong)(len < 0 ? b.Length - off : len) };

    private static string ErrText(Errno e) =>
        e == Errno.NOERRNO ? "nil" : e == GoErr.EOF ? "EOF" : (uint)e < GoErr.Base ? $"errno{(uint)e}" : "other";

    private static string Completions(List<Completion> cs)
    {
        if (cs.Count == 0)
        {
            return "-";
        }
        return string.Join(",", cs.OrderBy(c => c.ID).Select(c => $"{c.ID}/{c.N}/{ErrText(c.Err)}"));
    }

    private static List<Completion> WaitN(Func<List<Completion>, int, Errno> wait, int n)
    {
        var cs = new List<Completion>();
        while (cs.Count < n)
        {
            Assert.Equal(Errno.NOERRNO, wait(cs, n - cs.Count));
        }
        return cs;
    }

    private sealed class Run(GcsFake fake)
    {
        public readonly List<string> Lines = [];

        public void Res(string s) => Lines.Add("res " + s);

        public void Flush()
        {
            Lines.AddRange(fake.TakeLog().Select(l => "gcs " + l));
        }

        public void Objects()
        {
            Lines.AddRange(fake.Objects().Select(l => "obj " + l));
        }
    }

    private static StorageClient NewClient(GcsFake fake) => new(fake, new StaticTokenSource("tok"), ownsHandler: false);

    [Theory]
    [MemberData(nameof(ScenarioNames))]
    public void ScenarioMatchesGo(string name)
    {
        Environment.SetEnvironmentVariable("STORAGE_EMULATOR_HOST", Host);
        var fake = new GcsFake("bkt");
        var r = new Run(fake);
        fake.Reset();
        using StorageClient client = NewClient(fake);
        BucketHandle bkt = client.Bucket("bkt");
        CancellationToken ctx = CancellationToken.None;
        switch (name)
        {
            case "reader":
            {
                fake.Put("dir/pages.img", Pattern(1, 1000));
                var rd = new Gvx.Runsc.Checkpointgofer.Gcs.Reader(ctx, bkt.Object("dir/pages.img"), 256, 4, 3);
                r.Res($"limits {rd.MaxReadBytes()} {rd.MaxRanges()} {rd.MaxParallel()}");
                byte[] b0 = Pattern(0, 100), b1 = Pattern(0, 200), b2 = Pattern(0, 10), b3 = Pattern(0, 70), b4 = Pattern(0, 1);
                foreach (byte[] b in (byte[][])[b0, b1, b2, b3, b4])
                {
                    Array.Clear(b);
                }
                rd.AddRead(0, 0, null, default, Iov(b0));
                rd.AddRead(1, 900, null, default, Iov(b1));
                rd.AddRead(2, 1000, null, default, Iov(b2));
                List<Completion> cs = WaitN(rd.Wait, 3);
                rd.AddReadv(3, 50, 70, null, null, [Iov(b3, 0, 30), Iov(b3, 30)]);
                rd.AddRead(4, 999, null, default, Iov(b4));
                cs.AddRange(WaitN(rd.Wait, 2));
                r.Res("reads " + Completions(cs));
                int i = 0;
                foreach (byte[] b in (byte[][])[b0, b1, b2, b3, b4])
                {
                    r.Res($"data{i++} {Convert.ToHexStringLower(b)}");
                }
                r.Res("close " + ErrText(rd.Close()));
                r.Flush();
                break;
            }
            case "reader-errors":
            {
                fake.Put("dir/secret.img", Pattern(2, 10));
                fake.AddFault("media", "secret", 403, -1);
                var rd = new Gvx.Runsc.Checkpointgofer.Gcs.Reader(ctx, bkt.Object("dir/missing.img"), 64, 1, 1);
                rd.AddRead(0, 0, null, default, Iov(Pattern(0, 5)));
                r.Res("missing " + Completions(WaitN(rd.Wait, 1)));
                rd.Close();
                rd = new Gvx.Runsc.Checkpointgofer.Gcs.Reader(ctx, bkt.Object("dir/secret.img"), 64, 1, 1);
                rd.AddRead(0, 0, null, default, Iov(Pattern(0, 5)));
                r.Res("forbidden " + Completions(WaitN(rd.Wait, 1)));
                rd.Close();
                r.Flush();
                break;
            }
            case "writer-small" or "writer-large" or "writer-exact" or "writer-forbidden-multipart" or "writer-forbidden-resumable" or "writer-forbidden-chunk" or "writer-empty":
            {
                (int[] sizes, string fault) = name switch
                {
                    "writer-small" => ((int[])[100, 200, 300], ""),
                    "writer-large" => ([100000, 100000, 100000, 100000, 100000, 100000], ""),
                    "writer-exact" => ([262144, 262144], ""),
                    "writer-forbidden-multipart" => ([10], "multipart"),
                    "writer-forbidden-resumable" => ([300000], "resumable"),
                    "writer-forbidden-chunk" => ([300000], "chunk"),
                    _ => ([], ""),
                };
                if (fault != "")
                {
                    fake.AddFault(fault, "", 403, -1);
                }
                var wr = new Gvx.Runsc.Checkpointgofer.Gcs.Writer(ctx, bkt.Object("dir/checkpoint.img"), 256 << 10, 1, 2);
                r.Res($"limits {wr.MaxWriteBytes()} {wr.MaxRanges()} {wr.MaxParallel()}");
                var all = new List<Completion>();
                for (int i = 0; i < sizes.Length; i++)
                {
                    if (i >= 2)
                    {
                        all.AddRange(WaitN(wr.Wait, 1));
                    }
                    wr.AddWrite(i, null, default, Iov(Pattern(i, sizes[i])));
                }
                all.AddRange(WaitN(wr.Wait, sizes.Length - all.Count));
                r.Res("writes " + Completions(all));
                r.Res("finalize " + ErrText(wr.Finalize()));
                r.Res("close " + ErrText(wr.Close()));
                r.Flush();
                r.Objects();
                break;
            }
            case "writer-close":
            {
                var wr = new Gvx.Runsc.Checkpointgofer.Gcs.Writer(ctx, bkt.Object("dir/checkpoint.img"), 256 << 10, 1, 2);
                wr.AddWrite(0, null, default, Iov(Pattern(0, 100)));
                r.Res("writes " + Completions(WaitN(wr.Wait, 1)));
                r.Res("close " + ErrText(wr.Close()));
                r.Flush();
                r.Objects();
                break;
            }
            case "writer-writev":
            {
                var wr = new Gvx.Runsc.Checkpointgofer.Gcs.Writer(ctx, bkt.Object("dir/multi.img"), 256 << 10, 4, 1);
                byte[] v0 = Pattern(5, 40), v1 = Pattern(6, 24);
                wr.AddWritev(0, 64, null, null, [Iov(v0), Iov(v1)]);
                r.Res("writes " + Completions(WaitN(wr.Wait, 1)));
                r.Res("finalize " + ErrText(wr.Finalize()));
                r.Res("close " + ErrText(wr.Close()));
                r.Flush();
                r.Objects();
                break;
            }
            case "parallel-close":
            {
                var pw = new ParallelWriter(ctx, bkt, bkt.Object("dir/pages.img"), 64, 2, 8);
                var all = new List<Completion>();
                for (int i = 0; i < 20; i++)
                {
                    if (i - all.Count >= 8)
                    {
                        all.AddRange(WaitN(pw.Wait, 1));
                    }
                    pw.AddWrite(i, null, default, Iov(Pattern(i, 3)));
                }
                all.AddRange(WaitN(pw.Wait, 20 - all.Count));
                r.Res("writes " + Completions(all));
                r.Res("close " + ErrText(pw.Close()));
                r.Flush();
                r.Objects();
                break;
            }
            case var p when p.StartsWith("parallel-", StringComparison.Ordinal):
            {
                (int n, string op, int status) = name switch
                {
                    "parallel-0" => (0, "", 0),
                    "parallel-1" => (1, "", 0),
                    "parallel-1-copy" => (1, "move", 400),
                    "parallel-2" => (2, "", 0),
                    "parallel-33" => (33, "", 0),
                    "parallel-70" => (70, "", 0),
                    "parallel-1100" => (1100, "", 0),
                    "parallel-40-compose-forbidden" => (40, "compose", 403),
                    "parallel-0-forbidden" => (0, "multipart", 403),
                    "parallel-5-compose-failed" => (5, "compose", 400),
                    _ => throw new InvalidOperationException(name),
                };
                if (op != "")
                {
                    fake.AddFault(op, "", status, -1);
                }
                var pw = new ParallelWriter(ctx, bkt, bkt.Object("dir/pages.img"), 64, 2, 8);
                r.Res($"limits {pw.MaxWriteBytes()} {pw.MaxRanges()} {pw.MaxParallel()}");
                var all = new List<Completion>();
                var keep = new List<byte[]>();
                for (int i = 0; i < n; i++)
                {
                    if (i - all.Count >= 8)
                    {
                        all.AddRange(WaitN(pw.Wait, 1));
                    }
                    if (i % 3 == 2)
                    {
                        byte[] a = Pattern(i, 1 + i % 4), b = Pattern(i + 1000, 2);
                        keep.Add(a);
                        keep.Add(b);
                        pw.AddWritev(i, (ulong)(a.Length + b.Length), null, null, [Iov(a), Iov(b)]);
                    }
                    else
                    {
                        byte[] a = Pattern(i, 1 + i % 5);
                        keep.Add(a);
                        pw.AddWrite(i, null, default, Iov(a));
                    }
                }
                all.AddRange(WaitN(pw.Wait, n - all.Count));
                r.Res("writes " + Completions(all));
                r.Res("finalize " + ErrText(pw.Finalize()));
                r.Res("close " + ErrText(pw.Close()));
                r.Flush();
                r.Objects();
                GC.KeepAlive(keep);
                break;
            }
            case "fileserver-nobucket":
            {
                Exception e = Assert.ThrowsAny<Exception>(() => FileServer.New(ctx, new FileServerOptions { TokenSource = new StaticTokenSource("tok"), Handler = fake }));
                r.Res("new " + e.Message);
                break;
            }
            case var p when p.StartsWith("fileserver-perm-", StringComparison.Ordinal):
            {
                int mask = int.Parse(name["fileserver-perm-".Length..], System.Globalization.CultureInfo.InvariantCulture);
                FileServer fs = FileServer.New(ctx, new FileServerOptions
                {
                    AllowCheckpointReads = (mask & 1) != 0,
                    AllowCheckpointWrites = (mask & 2) != 0,
                    AllowFSCheckpointReads = (mask & 4) != 0,
                    AllowFSCheckpointWrites = (mask & 8) != 0,
                    TokenSource = new StaticTokenSource("tok"),
                    Bucket = "bkt",
                    ObjectPrefix = "ck/",
                    ParallelCompositeUpload = ParallelCompositeUploadMode.Disable,
                    Handler = fake,
                });
                foreach (string path in (string[])["checkpoint.img", "fscheckpoint.pb", "multitar.img", "pages_meta.img", "pages.img", "other.img"])
                {
                    string rs, ws;
                    try
                    {
                        IAsyncReader ar = fs.OpenRead(path);
                        rs = $"{ar.MaxReadBytes()}/{ar.MaxRanges()}/{ar.MaxParallel()}";
                        ar.Close();
                    }
                    catch (UnauthorizedAccessException)
                    {
                        rs = "other";
                    }
                    try
                    {
                        IAsyncWriter aw = fs.OpenWrite(path);
                        ws = $"{aw.MaxWriteBytes()}/{aw.MaxRanges()}/{aw.MaxParallel()}";
                        aw.Close();
                    }
                    catch (UnauthorizedAccessException)
                    {
                        ws = "other";
                    }
                    r.Res($"{path} r={rs} w={ws}");
                }
                fs.Destroy();
                r.Flush();
                break;
            }
            case var p when p.StartsWith("pcu-", StringComparison.Ordinal):
            {
                (ParallelCompositeUploadMode mode, string attrs, bool fault) = name switch
                {
                    "pcu-standard" => (ParallelCompositeUploadMode.Safe, "{\"kind\":\"storage#bucket\",\"name\":\"bkt\",\"storageClass\":\"STANDARD\"}", false),
                    "pcu-nearline" => (ParallelCompositeUploadMode.Safe, "{\"kind\":\"storage#bucket\",\"name\":\"bkt\",\"storageClass\":\"NEARLINE\"}", false),
                    "pcu-retention" => (ParallelCompositeUploadMode.Safe, "{\"kind\":\"storage#bucket\",\"name\":\"bkt\",\"storageClass\":\"STANDARD\",\"retentionPolicy\":{\"retentionPeriod\":\"3600\",\"effectiveTime\":\"2024-01-01T00:00:00Z\"}}", false),
                    "pcu-hold" => (ParallelCompositeUploadMode.Safe, "{\"kind\":\"storage#bucket\",\"name\":\"bkt\",\"storageClass\":\"STANDARD\",\"defaultEventBasedHold\":true}", false),
                    "pcu-softdelete" => (ParallelCompositeUploadMode.Safe, "{\"kind\":\"storage#bucket\",\"name\":\"bkt\",\"storageClass\":\"STANDARD\",\"softDeletePolicy\":{\"retentionDurationSeconds\":\"604800\",\"effectiveTime\":\"2024-01-01T00:00:00Z\"}}", false),
                    "pcu-softdelete-zero" => (ParallelCompositeUploadMode.Safe, "{\"kind\":\"storage#bucket\",\"name\":\"bkt\",\"storageClass\":\"STANDARD\",\"softDeletePolicy\":{\"retentionDurationSeconds\":\"0\"}}", false),
                    "pcu-forbidden" => (ParallelCompositeUploadMode.Safe, "", true),
                    "pcu-disable" => (ParallelCompositeUploadMode.Disable, "", false),
                    "pcu-force" => (ParallelCompositeUploadMode.Force, "{\"kind\":\"storage#bucket\",\"name\":\"bkt\",\"storageClass\":\"NEARLINE\"}", false),
                    _ => throw new InvalidOperationException(name),
                };
                if (attrs != "")
                {
                    fake.SetBucketAttrs(attrs);
                }
                if (fault)
                {
                    fake.AddFault("bucket", "", 403, -1);
                }
                FileServer fs = FileServer.New(ctx, new FileServerOptions
                {
                    AllowCheckpointWrites = true,
                    TokenSource = new StaticTokenSource("tok"),
                    Bucket = "bkt",
                    ObjectPrefix = "ck/",
                    ParallelCompositeUpload = mode,
                    Handler = fake,
                });
                IAsyncWriter aw = fs.OpenWrite("pages.img");
                string kind = aw is ParallelWriter ? "parallel" : "writer";
                r.Res($"pages {kind} {aw.MaxWriteBytes()}/{aw.MaxRanges()}/{aw.MaxParallel()}");
                byte[] a = Pattern(9, 50), b = Pattern(10, 60);
                aw.AddWrite(0, null, default, Iov(a));
                aw.AddWrite(1, null, default, Iov(b));
                r.Res("writes " + Completions(WaitN(aw.Wait, 2)));
                r.Res("finalize " + ErrText(aw.Finalize()));
                r.Res("close " + ErrText(aw.Close()));
                fs.Destroy();
                r.Flush();
                r.Objects();
                break;
            }
            default:
                throw new InvalidOperationException("unknown scenario " + name);
        }
        List<string> want = Scenarios("gcs.txt")[name];
        Assert.Equal(string.Join("\n", want), string.Join("\n", r.Lines));
    }

    /// <summary>Copies urpc traffic and fds and records it (the twin of urpcRelay).</summary>
    private sealed class Relay
    {
        private readonly Lock _mu = new();
        private readonly List<byte> _data = [];
        private int _fds;

        public void Run(UnetSocket src, UnetSocket dst)
        {
            byte[] buf = new byte[1 << 16];
            while (true)
            {
                var rd = src.Reader(true);
                rd.EnableFDs(128);
                if (rd.Read(buf, out long n) != Errno.NOERRNO)
                {
                    dst.Close();
                    return;
                }
                rd.ExtractFDs(out int[] fds);
                lock (_mu)
                {
                    _data.AddRange(buf.AsSpan(0, (int)n));
                    _fds += fds.Length;
                }
                var w = dst.Writer(true);
                if (fds.Length > 0)
                {
                    w.PackFDs(fds);
                }
                for (long off = 0; off < n;)
                {
                    if (w.Write(buf.AsSpan((int)off, (int)(n - off)), out long m) != Errno.NOERRNO)
                    {
                        return;
                    }
                    w.UnpackFDs();
                    off += m;
                }
                foreach (int fd in fds)
                {
                    Posix.Close(fd);
                }
            }
        }

        public (byte[] Data, int Fds) Take()
        {
            lock (_mu)
            {
                byte[] d = [.. _data];
                int f = _fds;
                _data.Clear();
                _fds = 0;
                return (d, f);
            }
        }
    }

    private static (int Fd, nint Map) Memfd(int size, int seed)
    {
        Assert.Equal(Errno.NOERRNO, Gvx.Memutil.Memutil.CreateMemFD("gcs-golden", 0, out long fd));
        Assert.Equal(0, Posix.Ftruncate((int)fd, size));
        long m = Posix.Mmap(0, (ulong)size, 3, 1, (int)fd, 0);
        Assert.True(m > 0);
        Pattern(seed, size).CopyTo(HostMemory.Span((nint)m, size));
        return ((int)fd, (nint)m);
    }

    [Fact]
    public void GoferMatchesGo()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("memfd and fd passing are Linux-only");
        }
        Environment.SetEnvironmentVariable("STORAGE_EMULATOR_HOST", Host);
        var fake = new GcsFake("bkt");
        fake.Reset();
        fake.Put("ck/pages_meta.img", Pattern(3, 300));
        var cmd = new CheckpointGoferCmd { Handler = fake };
        cmd.SetForTest(reads: true, writes: true, fsReads: false, fsWrites: false);
        UrpcServer us = cmd.Serve(new GCSOptions { HasToken = true, AccessToken = "tok", Bucket = "bkt", ObjectPrefix = "ck/" });
        Assert.Equal(Errno.NOERRNO, UnetSocket.SocketPair(false, out UnetSocket? cA, out UnetSocket? cB));
        Assert.Equal(Errno.NOERRNO, UnetSocket.SocketPair(false, out UnetSocket? sA, out UnetSocket? sB));
        us.StartHandling(sB!);
        var up = new Relay();
        var down = new Relay();
        new Thread(() => up.Run(cB!, sA!)) { IsBackground = true }.Start();
        new Thread(() => down.Run(sA!, cB!)) { IsBackground = true }.Start();
        var lines = new List<string>();
        void Flush(string res)
        {
            (byte[] u, int uf) = up.Take();
            if (u.Length > 0)
            {
                lines.Add($"rpc up {Convert.ToHexStringLower(u)} {uf}");
            }
            (byte[] d, int df) = down.Take();
            if (d.Length > 0)
            {
                lines.Add($"rpc down {Convert.ToHexStringLower(d)} {df}");
            }
            lines.AddRange(fake.TakeLog().Select(l => "gcs " + l));
            lines.Add("res " + res);
        }
        static string Other(Exception? e) => e is null ? "nil" : "other";

        AsyncFileClient c = AsyncFileClient.New(new UrpcClient(cA!));
        // The server checks the bucket for parallel composite upload on its own.
        for (int t = 0; t < 10000 && !fake.HasLogged("bucket "); t++)
        {
            Thread.Sleep(1);
        }
        Flush("openread-other " + Other(Record.Exception(() => c.OpenRead("other.img"))));
        Flush("openread-fs " + Other(Record.Exception(() => c.OpenRead("fscheckpoint.pb"))));

        IAsyncWriter aw = c.OpenWrite("checkpoint.img");
        Flush($"openwrite {aw.MaxWriteBytes()} {aw.MaxRanges()} {aw.MaxParallel()}");
        (int sfd, _) = Memfd(4096, 7);
        Errno e = aw.RegisterSourceFD(sfd, 4096, null, out object? src);
        Flush("regsrc " + ErrText(e));
        aw.AddWrite(0, src, new FileRange(0, 1000), default);
        List<Completion> cs = WaitN(aw.Wait, 1);
        aw.AddWritev(1, 600, src, [new FileRange(2000, 2600)], []);
        cs.AddRange(WaitN(aw.Wait, 1));
        Flush("writes " + Completions(cs));
        Flush("finalize " + ErrText(aw.Finalize()));
        Flush("wclose " + ErrText(aw.Close()));

        aw = c.OpenWrite("pages_meta.img");
        Assert.Equal(Errno.NOERRNO, aw.RegisterSourceFD(sfd, 4096, null, out src));
        aw.AddWritev(0, 600, src, [new FileRange(2000, 2100), new FileRange(3000, 3500)], []);
        Flush("writes-bad " + Completions(WaitN(aw.Wait, 1)));
        Flush("finalize-bad " + ErrText(aw.Finalize()));
        e = aw.Close();
        string text = e == Errno.NOERRNO ? "nil" : Convert.ToHexStringLower(Encoding.UTF8.GetBytes(((AsyncReadWriter)aw).LastError ?? e.Message()));
        Flush("wclose-bad " + text);

        IAsyncReader ar = c.OpenRead("checkpoint.img");
        Flush($"openread {ar.MaxReadBytes()} {ar.MaxRanges()} {ar.MaxParallel()}");
        (int dfd, nint m) = Memfd(4096, 0);
        e = ar.RegisterDestinationFD(dfd, 4096, null, out object? dst);
        Flush("regdst " + ErrText(e));
        ar.AddRead(0, 0, dst, new FileRange(0, 1000), default);
        ar.AddReadv(1, 1000, 700, dst, [new FileRange(1000, 1300), new FileRange(2000, 2400)], []);
        Flush("reads " + Completions(WaitN(ar.Wait, 2)));
        lines.Add("res data " + GcsFake.Crc(HostMemory.Span(m, 2400)));
        Assert.Equal(Errno.NOERRNO, ar.Close());
        Flush("rclose");

        ar = c.OpenRead("pages_meta.img");
        Assert.Equal(Errno.NOERRNO, ar.RegisterDestinationFD(dfd, 4096, null, out dst));
        ar.AddRead(0, 100, dst, new FileRange(0, 400), default);
        Flush("meta " + Completions(WaitN(ar.Wait, 1)) + " " + GcsFake.Crc(HostMemory.Span(m, 200)));
        Assert.Equal(Errno.NOERRNO, ar.Close());
        Flush("rclose");

        ar = c.OpenRead("pages.img");
        Assert.Equal(Errno.NOERRNO, ar.RegisterDestinationFD(dfd, 4096, null, out dst));
        ar.AddRead(0, 0, dst, new FileRange(0, 4096), default);
        Flush($"pages {ar.MaxReadBytes()} {ar.MaxRanges()} {ar.MaxParallel()} {Completions(WaitN(ar.Wait, 1))}");
        Assert.Equal(Errno.NOERRNO, ar.Close());
        Flush("rclose");

        aw = c.OpenWrite("pages.img");
        Flush($"openwrite-pages {aw.MaxWriteBytes()} {aw.MaxRanges()} {aw.MaxParallel()}");
        Assert.Equal(Errno.NOERRNO, aw.RegisterSourceFD(sfd, 4096, null, out src));
        aw.AddWrite(0, src, new FileRange(0, 4096), default);
        aw.AddWritev(1, 300, src, [new FileRange(0, 100), new FileRange(1000, 1200)], []);
        Flush("writes " + Completions(WaitN(aw.Wait, 2)));
        e = aw.Finalize();
        // Part deletions run on their own after the composition.
        for (int t = 0; t < 10000 && fake.Objects().Any(o => o.Contains("_R_part_", StringComparison.Ordinal)); t++)
        {
            Thread.Sleep(1);
        }
        Flush("finalize " + ErrText(e));
        Assert.Equal(Errno.NOERRNO, aw.Close());
        Flush("wclose");
        lines.AddRange(fake.Objects().Select(l => "obj " + l));

        c.DecRef();
        us.Stop(0);
        Flush("stop");
        Posix.Close(sfd);
        Posix.Close(dfd);

        List<string> want = Scenarios("gofer.txt")["gofer"];
        Assert.Equal(string.Join("\n", want), string.Join("\n", lines));
    }
}

[Collection(RunscCmdCollection.Name)]
public sealed class CheckpointGoferCliGoldenTests
{
    public static TheoryData<string> CaseNames()
    {
        var d = new TheoryData<string>();
        foreach (string l in Golden.Lines("gcs", "cli.txt").Where(l => l.StartsWith("== ", StringComparison.Ordinal)))
        {
            d.Add(l[3..]);
        }
        return d;
    }

    [Theory]
    [MemberData(nameof(CaseNames))]
    public void MatchesGo(string name)
    {
        (string[] flags, string opts) = name switch
        {
            "no-mode" => ((string[])["-sock-fd=SOCK", "-gcs-opts-fd=OPTS"], "{\"bucket\":\"b\"}"),
            "no-sock" => (["-allow-checkpoint-reads", "-gcs-opts-fd=OPTS"], "{\"bucket\":\"b\"}"),
            "no-opts" => (["-allow-checkpoint-reads", "-sock-fd=SOCK"], "{\"bucket\":\"b\"}"),
            "bad-json" => (["-allow-checkpoint-reads", "-sock-fd=SOCK", "-gcs-opts-fd=OPTS"], "{\"bucket\":"),
            "bad-type" => (["-allow-checkpoint-reads", "-sock-fd=SOCK", "-gcs-opts-fd=OPTS"], "{\"bucket\":5}"),
            "no-bucket" => (["-allow-checkpoint-reads", "-sock-fd=SOCK", "-gcs-opts-fd=OPTS"], "{\"object_prefix\":\"x/\"}"),
            "bad-pcu" => (["-allow-checkpoint-writes", "-sock-fd=SOCK", "-gcs-opts-fd=OPTS"], "{\"bucket\":\"b\",\"parallel_composite_upload\":\"maybe\"}"),
            _ => throw new InvalidOperationException(name),
        };
        // The command owns the descriptors it is given, so the test passes
        // fresh ones, never fixed numbers that this process already uses.
        Assert.Equal(0, Posix.Socketpair(1, 1 | Gvx.Abi.Linux.SOCK_CLOEXEC, 0, out int s0, out int s1));
        Assert.Equal(0, Posix.Pipe2(Gvx.Abi.Linux.O_CLOEXEC, out int pr, out int pw));
        byte[] ob = Encoding.UTF8.GetBytes(opts);
        Assert.Equal(ob.Length, (int)Posix.Write(pw, ob));
        Posix.Close(pw);
        bool usesSock = flags.Any(f => f.Contains("SOCK", StringComparison.Ordinal)) && flags.Any(f => f.Contains("OPTS", StringComparison.Ordinal)) && flags.Length == 3;
        string[] args = flags.Select(f => f.Replace("SOCK", s1.ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal)
            .Replace("OPTS", pr.ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal)).ToArray();
        string[] osArgs = ["checkpointgofer", "--debug-log=", "checkpointgofer", .. args];
        var stdout = new StringWriter { NewLine = "\n" };
        var stderr = new StringWriter { NewLine = "\n" };
        IEmitter oldTarget = Log.Current.Emitter;
        LogLevel oldLevel = Log.Level;
        int exit;
        try
        {
            exit = GoProcess.RunScoped(osArgs, stdout, stderr, Stream.Null, () =>
            {
                CheckpointGofercli.Main(osArgs);
                return -1;
            });
        }
        finally
        {
            Log.SetTarget(oldTarget);
            Log.SetLevel(oldLevel);
        }
        if (!usesSock)
        {
            // Usage errors return before taking the descriptors.
            Posix.Close(s1);
            Posix.Close(pr);
        }
        Posix.Close(s0);
        var want = new List<string>();
        List<string>? cur = null;
        foreach (string l in Golden.Lines("gcs", "cli.txt"))
        {
            if (l.StartsWith("== ", StringComparison.Ordinal))
            {
                cur = l[3..] == name ? want : null;
            }
            else
            {
                cur?.Add(l);
            }
        }
        var got = new List<string> { $"res exit {exit}" };
        got.AddRange(stderr.ToString().TrimEnd('\n').Split('\n').Select(l => "err " + l));
        Assert.Equal(string.Join("\n", want), string.Join("\n", got));
    }
}
