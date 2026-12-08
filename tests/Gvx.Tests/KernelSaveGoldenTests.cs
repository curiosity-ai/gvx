// Differential tests of kernel checkpoints against
// oracle/kernelgolden/kernel_save_test.go (tests/golden/kernelsave).

using Gvx.State;
using SmCpuid = Gvx.Sentry.StateModel.Cpuid;
using SmKernel = Gvx.Sentry.StateModel.Sentry.Kernel;
using StateT = Gvx.State.State;

namespace Gvx.Tests;

public sealed class KernelSaveGoldenTests
{
    public static readonly TheoryData<string> Scenarios = ["init"];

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

    internal static void AssertCanon(string want, string got)
    {
        // GVX_CANON_DUMP names a directory for the two texts, for diffing.
        if (Environment.GetEnvironmentVariable("GVX_CANON_DUMP") is { Length: > 0 } dump)
        {
            File.WriteAllText(Path.Combine(dump, "want.txt"), want);
            File.WriteAllText(Path.Combine(dump, "got.txt"), got);
        }
        if (want == got)
        {
            return;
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
