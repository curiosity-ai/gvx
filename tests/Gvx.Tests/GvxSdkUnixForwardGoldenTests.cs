// Replays tests/golden/gvxsdk/unixfwd.txt, which oracle/gvxsdkgolden
// (unixfwd_golden_test.go) writes from the real pkg/gvx: the seccomp rules
// that Unix forwards, guest socket port forwards, and helper processes add
// to the embedding process. The forwards themselves run in the
// whole-system cases of GvxBootE2ETests.

using System.Text;
using Gvx.Sdk;
using Xunit;

namespace Gvx.Tests;

public sealed class GvxSdkUnixForwardGoldenTests
{
    [Fact]
    public void UnixForwardGolden()
    {
        Assert.SkipUnless(System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64, "the golden holds linux/amd64 system call numbers");
        var b = new StringBuilder();
        foreach ((string name, Config cfg) in new[]
        {
            ("unix-forward", new Config { NetworkMode = NetworkMode.None, UnixForwards = [new UnixForward { GuestPath = "/run/a.sock", HostSocket = "/tmp/a.sock" }] }),
            ("publish-unix", new Config { NetworkMode = NetworkMode.None, PortForwards = [new PortForward { Protocol = "unix", HostSocket = "/tmp/p.sock", GuestSocket = "/run/p.sock" }] }),
        })
        {
            b.Append($"embedder {name}\n{GvxSdk.EmbedderRules(cfg, false, false)}\n");
        }
        foreach (long[]? pids in new long[]?[] { null, [0, 42, -1, 7] })
        {
            b.Append($"helper [{string.Join(' ', pids ?? [])}]\n{GvxSdk.HelperChildSeccompRules(pids)}\n");
        }
        string[] want = Golden.Lines("gvxsdk", "unixfwd.txt");
        string[] got = b.ToString().TrimEnd('\n').Split('\n');
        for (int i = 0; i < Math.Min(want.Length, got.Length); i++)
        {
            Assert.Equal(want[i], got[i]);
        }
        Assert.Equal(want.Length, got.Length);
    }
}
