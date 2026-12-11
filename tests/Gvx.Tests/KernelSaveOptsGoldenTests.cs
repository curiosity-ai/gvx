// Differential tests of state.SaveOpts.Save, the restore of split pages
// files, and the kernel's checkpoint generations against
// oracle/kernelgolden/kernel_saveopts_test.go (tests/golden/kernelsave).

using System.Buffers.Binary;
using System.Text;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.State.Stateio;
using Gvx.Secio;
using Writer = Gvx.State.Wire.Writer;
using PgPb = Gvx.Sentry.Pgalloc.Proto;
using SentryState = Gvx.Sentry.State.State;
using StateSaveOpts = Gvx.Sentry.State.SaveOpts;
using StateT = Gvx.State.State;

namespace Gvx.Tests;

[Collection(KernelFixtureCollection.Name)]
public sealed class KernelSaveOptsGoldenTests : IDisposable
{
    // The checkpoints hold the recording host's floating point state.
    private readonly FpuHostPin _fpu = FpuHostPin.Recorded("kernelsave");

    public void Dispose() => _fpu.Dispose();

    private static readonly byte[] s_key = Encoding.ASCII.GetBytes("kernel-saveopts-key");

    private sealed record Scenario(string Name, string Base, bool Pages, bool Key, bool Resume, bool Autosave, bool Fail);

    // oracle kernelSaveOptsScenarios.
    private static readonly Scenario[] s_scenarios =
    [
        new("saveopts", "procs", Pages: true, Key: true, Resume: true, Autosave: false, Fail: false),
        new("saveoptsexit", "signals", Pages: false, Key: false, Resume: false, Autosave: true, Fail: false),
        new("saveoptserr", "landlock", Pages: false, Key: false, Resume: true, Autosave: false, Fail: true),
    ];

    // oracle kernelSaveOptsMasked.
    private static readonly HashSet<string> s_masked =
    [
        "cpu_usage", "gvisor_cpu_usage", "gvisor_wall_time", "timestamp", "_timestamp",
        "gvisor_tsc_snapshot_cycle", "gvisor_tsc_snapshot_frequency", "gvisor_tsc_snapshot_realtime_nsec",
    ];

    public static readonly TheoryData<string> Names = ["saveopts", "saveoptsexit", "saveoptserr"];

    /// <summary>
    /// SaveOpts.Save on the C# fixture gives Go's error, save status, task
    /// state, and state file metadata (saveopts.txt), and the same kernel
    /// graph and memory file data as Go's save, its pages files included.
    /// </summary>
    [Theory]
    [MemberData(nameof(Names))]
    public void SaveMatchesGo(string name)
    {
        if (!KernelSaveScenario.Supported())
        {
            return;
        }
        Scenario sc = Array.Find(s_scenarios, s => s.Name == name)!;
        string[] block = GoldenBlock(name);
        KernelTestFixture f = KernelSaveScenario.Build(sc.Base, out IDisposable scope);
        using (scope)
        {
            (List<string> lines, byte[] state, byte[]? meta, byte[]? pages) = Save(f, sc);
            Assert.Equal(block.Where(l => !l.StartsWith("restored ", StringComparison.Ordinal)), lines);
            if (sc.Fail)
            {
                return;
            }
            byte[] payload = Unwrap(state, sc.Key ? s_key : null, out _);
            byte[] goPayload = Unwrap(Golden.Bytes("kernelsave", name + ".state"), sc.Key ? s_key : null, out _);
            byte[] got = sc.Pages ? JoinSplit(payload, meta!, pages!) : payload;
            byte[] want = sc.Pages ? JoinSplit(goPayload, Golden.Bytes("kernelsave", name + ".pagesmeta"), Golden.Bytes("kernelsave", name + ".pages")) : goPayload;
            KernelSaveGoldenTests.AssertCanon(
                StateCanon.KernelText(new MemoryStream(want), KernelSaveGoldenTests.ProcessGlobals),
                StateCanon.KernelText(new MemoryStream(got), KernelSaveGoldenTests.ProcessGlobals));
        }
    }

    /// <summary>
    /// Go's split checkpoint (a keyed state file with pages metadata and
    /// pages files) restores into the C# kernel through an AsyncMFLoader,
    /// and its tasks run the base's restore script as Go's do.
    /// </summary>
    [Fact]
    public void GoSplitCheckpointRestores()
    {
        if (!KernelSaveScenario.Supported())
        {
            return;
        }
        KernelTestFixture orig = KernelSaveScenario.Build("procs", out IDisposable scope);
        using (scope)
        {
            KernelTestFixture f = RestoreSplit(orig, "procs", Golden.Bytes("kernelsave", "saveopts.state"), s_key,
                Golden.Bytes("kernelsave", "saveopts.pagesmeta"), Golden.Bytes("kernelsave", "saveopts.pages"));
            CheckpointGeneration gen = f.K.CheckpointGen();
            Assert.Contains($"restored gen {{Count:{gen.Count} Restore:{(gen.Restore ? "true" : "false")}}}", GoldenBlock("saveopts"));
            Replay(f, "procs", Golden.Lines("kernelsave", "saveopts.restore.txt"));
        }
    }

    /// <summary>A C# split checkpoint restores into the C# kernel, whose tasks run as Go's restored ones do.</summary>
    [Fact]
    public void CSharpSplitCheckpointRestores()
    {
        if (!KernelSaveScenario.Supported())
        {
            return;
        }
        Scenario sc = s_scenarios[0];
        KernelTestFixture orig = KernelSaveScenario.Build(sc.Base, out IDisposable scope);
        using (scope)
        {
            (_, byte[] state, byte[]? meta, byte[]? pages) = Save(orig, sc);
            KernelTestFixture f = RestoreSplit(orig, sc.Base, state, s_key, meta!, pages!);
            Replay(f, sc.Base, Golden.Lines("kernelsave", "saveopts.restore.txt"));
        }
    }

    /// <summary>The checkpoint generations, waiters, and save status follow Go's (the tail of saveopts.txt).</summary>
    [Fact]
    public void CheckpointGenerationsMatchGo()
    {
        string[] golden = Golden.Lines("kernelsave", "saveopts.txt");
        int start = Array.FindIndex(golden, l => l.StartsWith("gen ", StringComparison.Ordinal));
        var k = new Kernel(null!);
        var out_ = new List<string>();
        Action<CheckpointGeneration, Exception?> Cb(string name) =>
            (g, err) => out_.Add($"gen cb {name} count={g.Count} restore={B(g.Restore)} err={E(err)}");
        void Gen()
        {
            CheckpointGeneration g = k.CheckpointGen();
            out_.Add($"gen count={g.Count} restore={B(g.Restore)}");
        }
        Gen();
        object a = k.CheckpointWait.Register(Cb("a"), 1);
        object b = k.CheckpointWait.Register(Cb("b"), 2);
        k.OnCheckpointAttempt(null);
        Gen();
        k.OnCheckpointAttempt(new InvalidOperationException("attempt failed"));
        Gen();
        k.CheckpointWait.Unregister(a);
        k.CheckpointWait.Unregister(b);
        object c = k.CheckpointWait.Register(Cb("c"), 1);
        k.CheckpointWait.Unregister(c);
        object d = k.CheckpointWait.Register(Cb("d"), 4);
        k.IncCheckpointGenOnRestore();
        Gen();
        k.CheckpointWait.Unregister(d);
        d = k.CheckpointWait.Register(Cb("d"), 3);
        k.CheckpointWait.Unregister(d);
        object e = k.CheckpointWait.Register(Cb("e"), 100);
        k.SignalAllCheckpointWaiters(new InvalidOperationException("Loader destroyed"));
        k.SignalAllCheckpointWaiters(new InvalidOperationException("again"));
        k.CheckpointWait.Unregister(e);
        k.SetSaveError(new InvalidOperationException("first error"));
        k.SetSaveSuccess(false);
        (bool saved, bool autosaved, Exception? serr) = k.SaveStatus();
        out_.Add($"status saved={B(saved)} autosaved={B(autosaved)} err={E(serr)}");
        Assert.Equal(golden[start..], out_);
    }

    /// <summary>WaitForCheckpoint returns the error of the next checkpoint attempt.</summary>
    /// <remarks>
    /// WaitForCheckpoint reads the generation before it registers, as Go
    /// does, and a waiter whose generation has already passed at
    /// registration gets nil. So the attempt runs only once the waiter is
    /// registered; an attempt in that window would make the result nil.
    /// </remarks>
    [Fact]
    public void WaitForCheckpointReturnsAttemptError()
    {
        var k = new Kernel(null!);
        var err = new InvalidOperationException("boom");
        Exception? got = null;
        var waiter = new Thread(() => got = k.WaitForCheckpoint());
        waiter.Start();
        while (k.CheckpointWait.WaiterCountForTest() == 0)
        {
            Assert.True(waiter.IsAlive, "WaitForCheckpoint returned before any checkpoint attempt");
            Thread.Sleep(1);
        }
        k.OnCheckpointAttempt(err);
        Assert.True(waiter.Join(TimeSpan.FromSeconds(30)), "WaitForCheckpoint did not return after the attempt");
        Assert.Same(err, got);
    }

    private static string B(bool b) => b ? "true" : "false";

    private static string E(Exception? e) => e?.Message ?? "<nil>";

    // The block of saveopts.txt that starts at the line name.
    private static string[] GoldenBlock(string name)
    {
        string[] golden = Golden.Lines("kernelsave", "saveopts.txt");
        int i = Array.IndexOf(golden, name);
        int end = i + 1;
        while (end < golden.Length && (golden[end].Contains(' ', StringComparison.Ordinal) && !golden[end].StartsWith("gen ", StringComparison.Ordinal)))
        {
            end++;
        }
        return golden[i..end];
    }

    // Saves f with SaveOpts.Save as the oracle does and returns the
    // saveopts.txt lines, the state file, and the pages files.
    private static (List<string> Lines, byte[] State, byte[]? Meta, byte[]? Pages) Save(KernelTestFixture f, Scenario sc)
    {
        var state = new MemoryStream();
        var meta = new MemoryStream();
        var pages = new ByteWriter();
        var opts = new StateSaveOpts
        {
            Destination = state,
            Metadata = new Dictionary<string, string>(StringComparer.Ordinal) { ["container_name"] = "saveopts" },
            Resume = sc.Resume,
            Autosave = sc.Autosave,
            GraphEngine = false,
        };
        if (sc.Key)
        {
            opts.Key = s_key;
        }
        if (sc.Pages)
        {
            opts.PagesMetadata = meta;
            opts.PagesFile = new IOWriter(pages, 1 << 20, 16, 4);
        }
        KernelSaveExt4.FreezeDiskClocks(f);
        Exception? err = opts.Save(f.K, null);
        var lines = new List<string> { sc.Name, $"err {E(err)}" };
        Assert.Equal(sc.Fail, err is not null);
        (bool saved, bool autosaved, Exception? serr) = f.K.SaveStatus();
        lines.Add($"status saved={B(saved)} autosaved={B(autosaved)} err={E(serr)}");
        if (!sc.Resume)
        {
            f.K.WaitExited();
        }
        lines.Add($"exiting {B(f.K.TaskSet()!.IsExiting())}");
        if (sc.Fail)
        {
            return (lines, [], null, null);
        }
        byte[] stateBytes = state.ToArray();
        Unwrap(stateBytes, sc.Key ? s_key : null, out Dictionary<string, string> md);
        foreach (string k in md.Keys.Order(StringComparer.Ordinal))
        {
            lines.Add($"meta {k}={(s_masked.Contains(k) ? "*" : md[k])}");
        }
        return (lines, stateBytes, sc.Pages ? meta.ToArray() : null, sc.Pages ? pages.Data.ToArray() : null);
    }

    // The payload of a state file and its metadata.
    private static byte[] Unwrap(byte[] state, byte[]? key, out Dictionary<string, string> metadata)
    {
        using Stream r = SentryState.NewStatefileReader(new MemoryStream(state), key, out metadata);
        var payload = new MemoryStream();
        r.CopyTo(payload);
        ((Gvx.Compressio.VerifiableStream)r).Verify();
        return payload.ToArray();
    }

    // oracle kernelJoinSplit: the SaveTo layout of a split checkpoint.
    private static byte[] JoinSplit(byte[] payload, byte[] pagesMeta, byte[] pages)
    {
        ulong n = BinaryPrimitives.ReadUInt64LittleEndian(pagesMeta);
        var pb = PgPb.MemoryFileMetadataProto.Parser.ParseFrom(pagesMeta, 8, (int)n);
        var b = new MemoryStream();
        b.Write(payload);
        b.Write(pagesMeta, 0, 8 + (int)n);
        var ww = new Writer(b);
        ulong off = 0;
        foreach (PgPb.MemAcctRangeProto ma in pb.MemAcct)
        {
            if (!ma.KnownCommitted)
            {
                continue;
            }
            ulong l = ma.End - ma.Start;
            StateT.WriteHeader(ww, l, false);
            b.Write(pages, (int)off, (int)l);
            off += l;
        }
        Assert.Equal((ulong)pages.Length, off);
        b.Write(pagesMeta, 8 + (int)n, pagesMeta.Length - 8 - (int)n);
        return b.ToArray();
    }

    // oracle kernelRestoreSplit.
    private static KernelTestFixture RestoreSplit(KernelTestFixture orig, string baseName, byte[] state, byte[] key, byte[] pagesMeta, byte[] pages)
    {
        Stream sr = SentryState.NewStatefileReader(new MemoryStream(state), key, out _);
        KernelTestFixture f = KernelTestFixture.Restore(sr, orig, KernelSaveScenario.RestoreContext(baseName),
            mf => new AsyncMFLoader(Gvx.Context.Background(), new MemoryStream(pagesMeta), new IOReader(new BytesReaderAt(pages), 1 << 20, 16, 4), mf));
        ((Gvx.Compressio.VerifiableStream)sr).Verify();
        f.K.IncCheckpointGenOnRestore();
        return f;
    }

    // Starts the restored kernel, dumps it, and replays the restore script.
    private static void Replay(KernelTestFixture f, string baseName, string[] golden)
    {
        Assert.Null(f.K.Start());
        f.Dump();
        KernelSaveGoldenTests.ReplayAfterDump(f, golden, KernelSaveScenario.RestoreScript(baseName));
    }

    private sealed class ByteWriter : Gvx.Io.IWriter
    {
        public readonly List<byte> Data = [];

        public Errno Write(ReadOnlySpan<byte> p, out int n)
        {
            Data.AddRange(p.ToArray());
            n = p.Length;
            return Errno.NOERRNO;
        }
    }
}
