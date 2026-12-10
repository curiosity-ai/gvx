// Differential tests of Kernel.ExtractRootfsUpperLayer against
// oracle/kernelgolden/kernel_extract_test.go (tests/golden/kernelsave/extract.txt):
// the C# kernel extracts the rootfs upper layer of Go's checkpoints.

using System.Security.Cryptography;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using MemutilPkg = Gvx.Memutil.Memutil;

namespace Gvx.Tests;

[Collection(KernelFixtureCollection.Name)]
public sealed class KernelExtractGoldenTests
{
    [Fact]
    public void ExtractMatchesGo()
    {
        if (!KernelSaveScenario.Supported())
        {
            return;
        }
        string[] golden = Golden.Lines("kernelsave", "extract.txt");
        var got = new List<string>();
        foreach (string line in golden)
        {
            string name = line[..line.IndexOf(':', StringComparison.Ordinal)];
            got.Add($"{name}: {Extract(name)}");
        }
        Assert.Equal(golden, got);
    }

    // Extracts the upper layer of Go's checkpoint of the scenario into a
    // fresh kernel on a fixture platform, as Go's kernelRestore sets one up.
    private static string Extract(string name)
    {
        byte[] state = Golden.Bytes("kernelsave", name + ".state");
        var f = new KernelTestFixture { Sched = new KernelFakeScheduler() };
        Gvx.Cpuid.Amd64.Cpuid.Initialize();
        MemutilPkg.CreateMemFD("kernel-golden-extract", 0, out long memfd);
        Assert.Equal(Errno.NOERRNO, MemoryFile.NewMemoryFile(memfd, new MemoryFileOpts { Accounting = MemoryLocked.NewMemoryLocked() }, out var mf));
        KernelT k = KernelTestFixture.NewRestoreKernel(f, mf!);
        string path = Path.Combine(Path.GetTempPath(), $"rck-extract-{Environment.ProcessId}-{name}.tar");
        try
        {
            using (var tar = new FileStream(path, FileMode.Create, FileAccess.ReadWrite))
            {
                IContext ctx = KernelSaveScenario.RestoreContext(name)(k.SupervisorContext());
                try
                {
                    k.ExtractRootfsUpperLayer(ctx, new MemoryStream(state), null, new BubbleClocks(f.Sched), tar.SafeFileHandle);
                }
                catch (Gvx.State.StateException e)
                {
                    return e.Message;
                }
            }
            byte[] b = File.ReadAllBytes(path);
            return $"ok {b.Length} {Convert.ToHexStringLower(SHA256.HashData(b))}";
        }
        finally
        {
            File.Delete(path);
        }
    }
}

internal sealed partial class KernelTestFixture
{
    /// <summary>A fresh kernel on f's platform that routes syscalls to the test table, as Restore makes.</summary>
    internal static KernelT NewRestoreKernel(KernelTestFixture f, MemoryFile mf)
    {
        f.K = new KernelT(f.Plat);
        lock (s_tableMu)
        {
            s_table ??= BuildTable();
        }
        TestSyscallRouter.Use(f.K, s_table);
        s_fixtures.Add(f.K, f);
        f.K.SetMemoryFile(mf);
        return f.K;
    }
}
