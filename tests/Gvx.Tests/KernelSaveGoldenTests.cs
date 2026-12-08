// Differential tests of kernel checkpoints against
// oracle/kernelgolden/kernel_save_test.go (tests/golden/kernelsave).

using Gvx.State;
using SmCpuid = Gvx.Sentry.StateModel.Cpuid;
using SmKernel = Gvx.Sentry.StateModel.Sentry.Kernel;
using StateT = Gvx.State.State;

namespace Gvx.Tests;

[Collection(KernelFixtureCollection.Name)]
public sealed class KernelSaveGoldenTests
{
    public static readonly TheoryData<string> Scenarios = ["init", "procs"];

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
        byte[] golden = Golden.Bytes("kernelsave", name + ".state");
        byte[] saved = KernelSaveScenario.Save(name, graphEngine: false);
        string want = StateCanon.KernelText(new MemoryStream(golden), ProcessGlobals);
        string got = StateCanon.KernelText(new MemoryStream(saved), ProcessGlobals);
        AssertCanon(want, got);
    }

    /// <summary>
    /// The graph engine (the default) saves the same kernel graph: its
    /// streams load into the model and save back with the wire engine to
    /// the graph Go saved.
    /// </summary>
    [Theory]
    [MemberData(nameof(Scenarios))]
    public void GraphEngineSaveLoads(string name)
    {
        if (!KernelSaveScenario.Supported())
        {
            return;
        }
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
        string want = StateCanon.KernelText(new MemoryStream(golden), ProcessGlobals);
        string got = StateCanon.KernelText(new MemoryStream([.. w.ToArray(), .. LegacyTail(rest.ToArray())]), ProcessGlobals);
        AssertCanon(want, got);
        Assert.True(mfStart > 0);
    }

    // Rewrites the graph-engine private memory file list at the end of a
    // SaveTo tail with the wire engine, so StateCanon can read it.
    private static byte[] LegacyTail(byte[] tail)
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
        return w.ToArray();
    }

    /// <summary>
    /// Masks the fields that process-wide state sets, which tests sharing
    /// the process change: PID namespace IDs count the namespaces of every
    /// kernel, and tmpfs size and inode limits follow the host memory size
    /// that runsc tests set (tmpfs.SetTotalHostMem).
    /// </summary>
    internal static string? ProcessGlobals(string type, string field, string text) => (type, field) switch
    {
        ("pkg/sentry/kernel.PIDNamespace", "id") => "*",
        ("pkg/sentry/fsimpl/tmpfs.filesystem", "maxSizeInPages" or "maxInodes") => "*",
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
