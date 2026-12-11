// Differential tests of kernel checkpoints against
// oracle/kernelgolden/kernel_save_test.go (tests/golden/kernelsave).

using Gvx.State;
using SmCpuid = Gvx.Sentry.StateModel.Cpuid;
using SmKernel = Gvx.Sentry.StateModel.Sentry.Kernel;
using StateT = Gvx.State.State;

namespace Gvx.Tests;

[Collection(KernelFixtureCollection.Name)]
public sealed class KernelSaveGoldenTests : IDisposable
{
    // The checkpoints hold the recording host's floating point state.
    private readonly FpuHostPin _fpu = FpuHostPin.Recorded("kernelsave");

    public void Dispose() => _fpu.Dispose();

    public static readonly TheoryData<string> Scenarios = ["init", "procs", "signals", "seccomp", "pipes", "sockets", "cputimers", "pidfd", "rights", "bound", "soerror", "keys", "pty", "devtmpfs", "sysfs", "procfs", "host", "netlo", "netudp", "ext4lite", "nettcp", "cgroupfs", "vfs", "procfds", "gofer", "goferdirect", "whiteout", "overlay", "overlaymf", "eventfd", "hosttty", "procnet", "neterrq", "hostinet", "signalfd", "procsys", "memdev", "sysvshm", "cgroup2", "cgroup2ctl", "cgroup2klog", "sysvsem", "procconf", "sysdev", "acl", "procsysconf", "hostpart", "hostfs", "hostmmap", "netring", "creds", "fifo", "procckptfds", "netwg", "netveth", "gofervalidate", "netneigh", "netmcast", "netrs"];

    /// <summary>
    /// The state model holds every field Go saves: a Go checkpoint loads into
    /// it and saves back to the same graph.
    /// </summary>
    [Theory]
    [MemberData(nameof(Scenarios))]
    public void ModelRoundTrip(string name)
    {
        byte[] golden = Golden.Bytes("kernelsave", name + ".state");
        var r = new MemoryStream(golden);
        var fs = new SmCpuid.FeatureSet();
        StateT.Load(r, fs);
        var k = new SmKernel.Kernel();
        StateT.Load(r, k);
        var w = new MemoryStream();
        StateT.SaveLegacy(w, fs);
        StateT.SaveLegacy(w, k);
        r.CopyTo(w);
        string want = StateCanon.KernelText(new MemoryStream(golden));
        string got = StateCanon.KernelText(new MemoryStream(w.ToArray()));
        AssertCanon(want, got);
    }

    /// <summary>
    /// The C# kernel fixture, saved with the wire engine, encodes the same
    /// graph as Go's save of the same fixture.
    /// </summary>
    [Theory]
    [MemberData(nameof(Scenarios))]
    public void SaveMatchesGo(string name)
    {
        if (!KernelSaveScenario.Supported())
        {
            return;
        }
        KernelSaveScenario.SkipUnlessRecordingUser(name);
        byte[] golden = Golden.Bytes("kernelsave", name + ".state");
        byte[] saved = KernelSaveScenario.Save(name, graphEngine: false);
        string want = StateCanon.KernelText(new MemoryStream(golden), MaskOf(name));
        string got = StateCanon.KernelText(new MemoryStream(saved), MaskOf(name));
        AssertCanon(want, got);
    }

    /// <summary>
    /// The graph engine (the default) saves the same kernel graph: its
    /// streams load into the model and save back with the wire engine to
    /// the graph Go saved, passed through the graph engine too. The graph
    /// format, Go's included, loads every empty slice of zero capacity as
    /// the shared zero-sized allocation.
    /// </summary>
    [Theory]
    [MemberData(nameof(Scenarios))]
    public void GraphEngineSaveLoads(string name)
    {
        if (!KernelSaveScenario.Supported())
        {
            return;
        }
        KernelSaveScenario.SkipUnlessRecordingUser(name);
        byte[] golden = Golden.Bytes("kernelsave", name + ".state");
        byte[] saved = KernelSaveScenario.Save(name, graphEngine: true);
        var r = new MemoryStream(saved);
        var fs = new SmCpuid.FeatureSet();
        StateT.Load(r, fs);
        var k = new SmKernel.Kernel();
        StateT.Load(r, k);
        var w = new MemoryStream();
        StateT.SaveLegacy(w, fs);
        StateT.SaveLegacy(w, k);
        // The memory file sections; the private memory file list is a graph stream.
        long mfStart = r.Position;
        var rest = new MemoryStream();
        r.CopyTo(rest);
        string want = StateCanon.KernelText(new MemoryStream(ThroughGraph(golden)), MaskOf(name));
        string got = StateCanon.KernelText(new MemoryStream([.. w.ToArray(), .. LegacyTail(rest.ToArray())]), MaskOf(name));
        AssertCanon(want, got);
        Assert.True(mfStart > 0);
    }

    // Passes the object streams of a wire-engine SaveTo output through the
    // graph engine and back; the memory file sections stay as they are.
    internal static byte[] ThroughGraph(byte[] wire)
    {
        var r = new MemoryStream(wire);
        var fs = new SmCpuid.FeatureSet();
        StateT.Load(r, fs);
        var k = new SmKernel.Kernel();
        StateT.Load(r, k);
        var g = new MemoryStream();
        StateT.SaveGraph(g, fs);
        StateT.SaveGraph(g, k);
        g.Position = 0;
        fs = new SmCpuid.FeatureSet();
        StateT.Load(g, fs);
        k = new SmKernel.Kernel();
        StateT.Load(g, k);
        var w = new MemoryStream();
        StateT.SaveLegacy(w, fs);
        StateT.SaveLegacy(w, k);
        r.CopyTo(w);
        return w.ToArray();
    }

    /// <summary>
    /// The C# kernel loads Go's checkpoint (Kernel.LoadFrom) and saves the
    /// graph that Go's load-then-save of the same checkpoint gives.
    /// </summary>
    [Theory]
    [MemberData(nameof(Scenarios))]
    public void LoadResaveMatchesGo(string name)
    {
        if (!KernelSaveScenario.Supported())
        {
            return;
        }
        KernelSaveScenario.SkipUnlessRecordingUser(name);
        byte[] golden = Golden.Bytes("kernelsave", name + ".state");
        byte[] want = Golden.Bytes("kernelsave", name + ".reload.state");
        // Go restores onto the clocks of the fixture it saved. A script that
        // sleeps moves them, so the restore takes the built fixture's.
        if (KernelSaveScenario.Script(name).Any(static l => l.StartsWith("sleep ", StringComparison.Ordinal)))
        {
            KernelTestFixture orig = KernelSaveScenario.Build(name, out IDisposable scope);
            using (scope)
            {
                KernelTestFixture r = KernelTestFixture.Restore(golden, orig, KernelSaveScenario.RestoreContext(name));
                byte[] resaved = KernelSaveScenario.Save(r, graphEngine: false);
                AssertCanon(StateCanon.KernelText(new MemoryStream(want), MaskOf(name)), StateCanon.KernelText(new MemoryStream(resaved), MaskOf(name)));
            }
            return;
        }
        KernelTestFixture f = KernelTestFixture.Restore(golden, null, KernelSaveScenario.RestoreContext(name));
        byte[] saved = KernelSaveScenario.Save(f, graphEngine: false);
        AssertCanon(StateCanon.KernelText(new MemoryStream(want), MaskOf(name)), StateCanon.KernelText(new MemoryStream(saved), MaskOf(name)));
    }

    /// <summary>
    /// The tasks of Go's checkpoint, restored into the C# kernel and
    /// started, run the scenario's restore script as Go's restored tasks do
    /// (restore.txt replays the operations and their dumps).
    /// </summary>
    [Theory]
    [MemberData(nameof(Scenarios))]
    public void RestoredTasksMatchGo(string name)
    {
        if (!KernelSaveScenario.Supported())
        {
            return;
        }
        KernelSaveScenario.SkipUnlessRecordingUser(name);
        string[] golden = Golden.Lines("kernelsave", name + ".restore.txt");
        KernelTestFixture orig = KernelSaveScenario.Build(name, out IDisposable scope);
        using (scope)
        {
            KernelTestFixture f = KernelTestFixture.Restore(Golden.Bytes("kernelsave", name + ".state"), orig, KernelSaveScenario.RestoreContext(name));
            Assert.Null(f.K.Start());
            f.Dump();
            ReplayAfterDump(f, golden, KernelSaveScenario.RestoreScript(name));
        }
    }

    /// <summary>
    /// A C# checkpoint of the scenario restores into the C# kernel, whose
    /// tasks run the restore script as Go's do.
    /// </summary>
    [Theory]
    [MemberData(nameof(Scenarios))]
    public void CSharpCheckpointRestores(string name)
    {
        if (!KernelSaveScenario.Supported())
        {
            return;
        }
        KernelSaveScenario.SkipUnlessRecordingUser(name);
        string[] golden = Golden.Lines("kernelsave", name + ".restore.txt");
        KernelTestFixture orig = KernelSaveScenario.Build(name, out IDisposable scope);
        using (scope)
        {
            byte[] state = KernelSaveScenario.Save(orig, graphEngine: true);
            KernelTestFixture f = KernelTestFixture.Restore(state, orig, KernelSaveScenario.RestoreContext(name));
            Assert.Null(f.K.Start());
            f.Dump();
            ReplayAfterDump(f, golden, KernelSaveScenario.RestoreScript(name));
        }
    }

    /// <summary>
    /// SaveTo fails as Go's does after the scripts of the save error
    /// scenarios (errors.txt).
    /// </summary>
    [Fact]
    public void SaveErrorsMatchGo()
    {
        if (!KernelSaveScenario.Supported())
        {
            return;
        }
        foreach (string line in Golden.Lines("kernelsave", "errors.txt"))
        {
            int colon = line.IndexOf(": ", StringComparison.Ordinal);
            string name = line[..colon];
            KernelTestFixture f = KernelSaveScenario.Build(name, out IDisposable scope);
            using (scope)
            {
                var e = Assert.Throws<StateException>(() => KernelSaveScenario.Save(f, graphEngine: false));
                Assert.Equal(line[(colon + 2)..], e.Message);
            }
        }
    }

    // Checks the dump f printed, then replays the operations of golden.
    internal static void ReplayAfterDump(KernelTestFixture f, string[] golden, string[]? script)
    {
        int i = f.Out.Count;
        Assert.Equal(golden[..i], f.Out);
        if (script is not null)
        {
            SockTestFixture? sf = null;
            foreach (string op in script)
            {
                KernelSaveScenario.Op(f, ref sf, op);
            }
            Assert.Equal(golden, f.Out);
            return;
        }
        while (i < golden.Length)
        {
            string line = golden[i];
            Assert.StartsWith("> ", line);
            int start = f.Out.Count;
            f.Op(line[2..]);
            for (int j = start; j < f.Out.Count; j++, i++)
            {
                Assert.True(i < golden.Length, $"extra output: {f.Out[j]}");
                Assert.Equal(golden[i], f.Out[j]);
            }
        }
        Assert.Equal(golden.Length, f.Out.Count);
    }

    // Rewrites the graph-engine private memory file list at the end of a
    // SaveTo tail with the wire engine, so StateCanon can read it.
    internal static byte[] LegacyTail(byte[] tail)
    {
        var r = new MemoryStream(tail);
        var reader = new Gvx.State.Wire.Reader(r);
        r.Position = 8 + (long)System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(tail);
        while (true)
        {
            long pos = r.Position;
            Header hdr = StateT.ReadHeaderMode(reader);
            if (hdr.Object)
            {
                r.Position = pos;
                break;
            }
            r.Position += (long)hdr.Length;
        }
        long metaPos = r.Position;
        var meta = new SmKernel.PrivateMemoryFileMetadata();
        StateT.Load(r, meta);
        var w = new MemoryStream();
        w.Write(tail, 0, (int)metaPos);
        StateT.SaveLegacy(w, meta);
        // The private MemoryFiles follow their list unchanged.
        r.CopyTo(w);
        return w.ToArray();
    }

    /// <summary>
    /// Masks the fields that process-wide state sets, which tests sharing
    /// the process change: PID namespace IDs count the namespaces of every
    /// kernel, and tmpfs size and inode limits follow the host memory size
    /// that runsc tests set (tmpfs.SetTotalHostMem).
    /// </summary>
    /// <summary>
    /// The mask of a scenario: ProcessGlobals, and for a directfs mount the
    /// fields the host gives (Go kernelGoferHostMask): the host identity of
    /// each file, its times, block size, size, and link count, and the host
    /// FDs of the inodes and their mappable files.
    /// </summary>
    internal static Func<string, string, string, string?> MaskOf(string name) =>
        name switch
        {
            "goferdirect" => static (t, f, text) => ProcessGlobals(t, f, text) ?? GoferHost(t, f),
            "hostfs" => static (t, f, text) => ProcessGlobals(t, f, text) ?? HostfsHost(t, f),
            _ => ProcessGlobals,
        };

    // The fields of a hostfs mount that the host gives (Go
    // kernelHostfsHostMask): the identity, inode number, times, blocks, and
    // link count of each host file, the record keys that name identities,
    // and the names of staged unlinked files, which hold the process ID.
    private static string? HostfsHost(string type, string field) => (type, field) switch
    {
        ("pkg/sentry/fsimpl/hostfs.hostID" or "pkg/sentry/fsimpl/hostfs.fileKey", _) => "*",
        ("pkg/sentry/fsimpl/hostfs.hostInfo", "atime" or "mtime" or "ctime" or "btime" or "blocks" or "nlink") => "*",
        ("pkg/sentry/fsimpl/hostfs.inode", "ino" or "savedTmpRel") => "*",
        _ => null,
    };

    private static string? GoferHost(string type, string field) => (type, field) switch
    {
        ("pkg/sentry/fsimpl/gofer.inoKey", _) => "*",
        ("pkg/sentry/fsimpl/gofer.inode", "atime" or "mtime" or "ctime" or "btime" or "btimeValid" or "blockSize" or "size" or "nlink") => "*",
        ("pkg/sentry/fsimpl/gofer.directfsInode", "controlFD") => "*",
        ("pkg/sentry/fsutil.MmapCachedFile", "fd") => "*",
        _ => null,
    };

    internal static string? ProcessGlobals(string type, string field, string text) => (type, field) switch
    {
        ("pkg/sentry/kernel.PIDNamespace", "id") => "*",
        ("pkg/sentry/fsimpl/tmpfs.filesystem", "maxSizeInPages" or "maxInodes") => "*",
        // The host fd of a gofer connection: Go pins it, and C# tests share
        // the process's fd table.
        ("pkg/sentry/fsimpl/gofer.filesystemOptions", "fd") => "*",
        _ => null,
    };

    // The object streams of a canonical text (the memory file follows them).
    private static string Streams(string text)
    {
        int i = text.IndexOf("mfmeta", StringComparison.Ordinal);
        return i < 0 ? text : text[..i];
    }

    internal static void AssertCanon(string want, string got)
    {
        if (want == got)
        {
            return;
        }
        // GVX_CANON_DUMP names a directory for the two texts, for diffing.
        if (Environment.GetEnvironmentVariable("GVX_CANON_DUMP") is { Length: > 0 } dump)
        {
            File.WriteAllText(Path.Combine(dump, "want.txt"), want);
            File.WriteAllText(Path.Combine(dump, "got.txt"), got);
        }
        string[] a = want.Split('\n');
        string[] b = got.Split('\n');
        for (int i = 0; i < Math.Min(a.Length, b.Length); i++)
        {
            if (a[i] != b[i])
            {
                Assert.Fail($"line {i + 1} differs\nwant: {Clip(a[i])}\ngot:  {Clip(b[i])}");
            }
        }
        Assert.Fail($"want {a.Length} lines, got {b.Length}");
    }

    private static string Clip(string s) => s.Length > 4000 ? s[..4000] + "..." : s;
}
