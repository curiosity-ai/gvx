// Replays tests/golden/pgallocasync/scripts.txt (oracle/golden_pgallocasync.go):
// MemoryFiles saved to a pages file and loaded back with asynchronous page
// loading, with awaited reads, reference drops, and failures while pages load.

using System.Globalization;
using System.Security.Cryptography;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.State.Stateio;
using Gvx.Sentry.Usage;

namespace Gvx.Tests;

public sealed class PgallocAsyncGoldenTests
{
    private static ulong U(string s) => ulong.Parse(s, CultureInfo.InvariantCulture);

    private static string Sum(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(SHA256.HashData(b)[..8]);

    private static string Err(Exception? e) => e?.Message ?? "<nil>";

    private static void Pattern(Span<byte> b, ulong off, ulong seed)
    {
        for (int i = 0; i < b.Length; i++)
        {
            ulong o = off + (ulong)i;
            b[i] = (byte)((byte)(o * 31 + seed) ^ (byte)(o >> 12));
        }
    }

    // Go: pgaRead.
    private static (string Errno, string Sum) Read(MemoryFile f, FileRange fr)
    {
        Errno e = f.MapInternal(fr, AccessType.ReadOnly, out BlockSeq bs);
        if (e != Errno.NOERRNO)
        {
            return (((uint)e).ToString(CultureInfo.InvariantCulture), "-");
        }
        byte[] buf = new byte[fr.Length()];
        e = BlockSeq.CopySeq(BlockSeq.Of(Block.FromSafeSlice(buf)), bs, out _);
        return e != Errno.NOERRNO ? (((uint)e).ToString(CultureInfo.InvariantCulture), "-") : ("0", Sum(buf));
    }

    private static MemoryFile NewFile(MemoryLocked acct)
    {
        Memutil.Memutil.CreateMemFD("pgallocasync-test", 0, out long fd);
        Errno err = MemoryFile.NewMemoryFile(fd, new MemoryFileOpts
        {
            DelayedEviction = DelayedEvictionType.DelayedEvictionManual,
            DisableIMAWorkAround = true,
            Accounting = acct,
        }, out MemoryFile? f);
        Assert.Equal(Errno.NOERRNO, err);
        return f!;
    }

    // Go: pgaFailReader.
    private sealed class FailReader(IAsyncReader inner, string mode, ManualResetEventSlim gate) : IAsyncReader
    {
        public Errno Close() => inner.Close();

        public ulong MaxReadBytes() => inner.MaxReadBytes();

        public int MaxRanges() => inner.MaxRanges();

        public int MaxParallel() => inner.MaxParallel();

        public bool NeedRegisterDestinationFD() => inner.NeedRegisterDestinationFD();

        public Errno RegisterDestinationFD(int fd, ulong size, ClientFileRangeSetting[]? settings, out object? df) =>
            inner.RegisterDestinationFD(fd, size, settings, out df);

        public void AddRead(int id, long off, object? dstFile, FileRange dstFR, Iovec dstMap) => inner.AddRead(id, off, dstFile, dstFR, dstMap);

        public void AddReadv(int id, long off, ulong total, object? dstFile, FileRange[]? dstFRs, Iovec[] dstMaps) =>
            inner.AddReadv(id, off, total, dstFile, dstFRs, dstMaps);

        public Errno Wait(List<Completion> cs, int minCompletions)
        {
            gate.Wait();
            if (mode == "wait")
            {
                return Errno.EIO;
            }
            int n = cs.Count;
            Errno err = inner.Wait(cs, minCompletions);
            for (int i = n; i < cs.Count; i++)
            {
                cs[i] = cs[i] with { N = 0, Err = Errno.EIO };
            }
            return err;
        }
    }

    private sealed class Pages : Gvx.Io.IWriter
    {
        public readonly List<byte> Data = [];

        public Errno Write(ReadOnlySpan<byte> p, out int n)
        {
            Data.AddRange(p.ToArray());
            n = p.Length;
            return Errno.NOERRNO;
        }
    }

    [Fact]
    public void ScriptsMatchGo()
    {
        if (!OperatingSystem.IsLinux() || Environment.SystemPageSize != 4096)
        {
            return;
        }
        string[] lines = Golden.Lines("pgallocasync", "scripts.txt");
        var got = new List<string>();
        int li = 0;
        while (li < lines.Length)
        {
            li = Scenario(lines, li, got);
        }
        Assert.Equal(lines.Length, got.Count);
        for (int i = 0; i < lines.Length; i++)
        {
            if (got[i] != lines[i])
            {
                Assert.Fail($"line {i + 1}:\n got: {got[i]}\nwant: {lines[i]}");
            }
        }
    }

    private static int Scenario(string[] lines, int li, List<string> got)
    {
        string[] h = lines[li++].Split(' ');
        Assert.Equal("scenario", h[0]);
        int nfiles = (int)U(h[2]);
        ulong maxRead = U(h[3]);
        int maxRanges = (int)U(h[4]);
        int maxParallel = (int)U(h[5]);
        bool throttled = h[6] == "true";
        string fail = h[7];
        got.Add(string.Join(' ', h));

        var srcs = new MemoryFile[nfiles];
        for (int i = 0; i < nfiles; i++)
        {
            srcs[i] = NewFile(MemoryLocked.NewMemoryLocked());
        }
        var held = new List<(int File, FileRange Fr)>();
        while (lines[li].StartsWith("alloc ", StringComparison.Ordinal) || lines[li].StartsWith("fill ", StringComparison.Ordinal))
        {
            string line = lines[li++];
            string[] a = line.Split(' ');
            int fi = (int)U(a[1]);
            if (a[0] == "alloc")
            {
                var opts = new AllocOpts { Kind = (MemoryKind)U(a[3]), MemCgID = (uint)U(a[4]), Mode = (AllocationMode)U(a[5]) };
                Errno e = srcs[fi].Allocate(U(a[2]), opts, out FileRange fr);
                string res = e == Errno.NOERRNO ? fr.ToString() : "err " + e.Message();
                if (e == Errno.NOERRNO)
                {
                    held.Add((fi, fr));
                }
                got.Add($"alloc {a[1]} {a[2]} {a[3]} {a[4]} {a[5]} => {res}");
            }
            else
            {
                var fr = new FileRange(U(a[2]), U(a[3]));
                Assert.Equal(Errno.NOERRNO, srcs[fi].MapInternal(fr, AccessType.WriteOnly, out BlockSeq bs));
                byte[] buf = new byte[fr.Length()];
                Pattern(buf, fr.Start, U(a[4]));
                Assert.Equal(Errno.NOERRNO, BlockSeq.CopySeq(bs, BlockSeq.Of(Block.FromSafeSlice(buf)), out _));
                got.Add(line);
            }
        }

        // Save every file to one metadata stream and one pages file.
        var meta = new MemoryStream();
        var pages = new Pages();
        Exception? saveErr = new InvalidOperationException("not done");
        AsyncPagesFileSave apfs = AsyncPagesFileSave.Start(new IOWriter(pages, 1 << 20, 16, 4), e => saveErr = e);
        foreach (MemoryFile f in srcs)
        {
            f.SaveTo(Gvx.Context.Background(), meta, new SaveOpts { PagesFile = apfs });
        }
        apfs.MemoryFilesDone();
        Assert.Null(saveErr);
        var want = new List<string>();
        foreach ((int file, FileRange fr) in held)
        {
            want.Add(Read(srcs[file], fr).Sum);
        }
        foreach (MemoryFile f in srcs)
        {
            f.Destroy();
        }
        byte[] metaBytes = meta.ToArray();
        byte[] pagesBytes = [.. pages.Data];
        got.Add($"save => {metaBytes.Length} {pagesBytes.Length} {Sum(metaBytes)} {Sum(pagesBytes)}");
        li++;

        // Load with asynchronous page loading.
        IAsyncReader ar = new IOReader(new Gvx.Secio.BytesReaderAt(pagesBytes), maxRead, maxRanges, maxParallel);
        using var gate = new ManualResetEventSlim();
        if (fail != "none")
        {
            ar = new FailReader(ar, fail, gate);
        }
        var apflDone = new TaskCompletionSource<Exception?>(TaskCreationOptions.RunContinuationsAsynchronously);
        AsyncPagesFileLoad apfl = AsyncPagesFileLoad.Start(ar, e => apflDone.SetResult(e), new AsyncPagesFileLoadOpts { Throttled = throttled });
        var accts = new MemoryLocked[nfiles];
        var dsts = new MemoryFile[nfiles];
        var fileDone = new TaskCompletionSource<Exception?>[nfiles];
        var lopts = new LoadOpts { PagesFile = apfl };
        var metaR = new MemoryStream(metaBytes);
        for (int i = 0; i < nfiles; i++)
        {
            accts[i] = MemoryLocked.NewMemoryLocked();
            dsts[i] = NewFile(accts[i]);
            var tcs = new TaskCompletionSource<Exception?>(TaskCreationOptions.RunContinuationsAsynchronously);
            fileDone[i] = tcs;
            lopts.DoneCallback = e => tcs.SetResult(e);
            Exception? lerr = null;
            try
            {
                dsts[i].LoadFrom(Gvx.Context.Background(), metaR, lopts);
            }
            catch (Exception e) when (e is Gvx.State.StateException or IOException)
            {
                lerr = e;
            }
            got.Add($"load {i} => {Err(lerr)}");
            li++;
        }
        gate.Set();

        // Operations while pages load.
        while (true)
        {
            string line = lines[li];
            string[] a = line.Split(' ');
            if (a[0] == "await")
            {
                int fi = (int)U(a[1]);
                (string e, string sum) = Read(dsts[fi], new FileRange(U(a[2]), U(a[3])));
                got.Add($"await {a[1]} {a[2]} {a[3]} => {e} {sum}");
            }
            else if (a[0] == "decref")
            {
                int fi = (int)U(a[1]);
                var fr = new FileRange(U(a[2]), U(a[3]));
                int j = held.IndexOf((fi, fr));
                held.RemoveAt(j);
                want.RemoveAt(j);
                dsts[fi].DecRef(fr);
                got.Add(line);
            }
            else if (a[0] == "unthrottle")
            {
                apfl.Unthrottle();
                got.Add(line);
            }
            else
            {
                break;
            }
            li++;
        }

        // End loading and wait for the loader.
        apfl.MemoryFilesDone();
        Exception? apflErr = apflDone.Task.GetAwaiter().GetResult();
        string done = $"done => {Err(apflErr)}";
        for (int i = 0; i < nfiles; i++)
        {
            Exception? ferr = fileDone[i].Task.GetAwaiter().GetResult();
            done += $" | {Err(ferr)} {(dsts[i].IsAsyncLoading() ? "true" : "false")} {(uint)dsts[i].AwaitLoadAll()}";
        }
        got.Add(done);
        li++;
        foreach (MemoryFile f in dsts)
        {
            Assert.Equal(Errno.NOERRNO, f.WaitReleaserIdle(TestContext.Current.CancellationToken));
        }
        if (apflErr is null)
        {
            for (int i = 0; i < held.Count; i++)
            {
                (int file, FileRange fr) = held[i];
                (string e, string sum) = Read(dsts[file], fr);
                got.Add($"check {file} {fr.Start} {fr.End} => {e} {sum} {(sum == want[i] ? "true" : "false")}");
                li++;
            }
        }
        for (int i = 0; i < nfiles; i++)
        {
            AllocationStats st = dsts[i].AllocationStats();
            got.Add($"state {i} => {PgallocGoldenTests.Acct(accts[i])} ; {st.AllocatedBytes} {st.PendingReleaseBytes} {dsts[i].TotalSize()}");
            dsts[i].Destroy();
            li++;
        }
        return li;
    }
}
