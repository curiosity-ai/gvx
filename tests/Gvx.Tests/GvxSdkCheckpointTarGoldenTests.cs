// Replays tests/golden/gvxsdk/checkpointtar.txt, which
// oracle/gvxsdkgolden/checkpointtar_golden_test.go writes from the real
// pkg/gvx writeCheckpointTar inside a synctest bubble: the checkpoint bundle
// tar stream of CheckpointStream, byte for byte.

using System.Text;
using Gvx.Sdk;
using Gvx.Time;
using Xunit;

namespace Gvx.Tests;

public sealed class GvxSdkCheckpointTarGoldenTests
{
    // The start of a synctest bubble: midnight UTC, January 1, 2000.
    private static readonly GoTime s_bubbleStart = GoTime.FromUnixUtc(946684800, 0);

    [Fact]
    public void TarMatchesGo()
    {
        (string Name, byte[] Manifest, byte[] State, byte[] Meta, byte[] Pages)[] cases =
        [
            ("empty", [], [], [], []),
            ("small", Encoding.ASCII.GetBytes("{\"version\":1}"), Encoding.ASCII.GetBytes("state"), [1, 2, 3], Enumerable.Repeat((byte)0xab, 600).ToArray()),
            ("block", Enumerable.Repeat((byte)'m', 512).ToArray(), Enumerable.Repeat((byte)'s', 1024).ToArray(), [], new byte[513]),
        ];
        var sb = new StringBuilder();
        foreach (var c in cases)
        {
            var b = new MemoryStream();
            GvxSdk.WriteCheckpointTar(b, c.Manifest, c.State, c.Meta, c.Pages, s_bubbleStart);
            sb.Append($"case {c.Name} err=<nil> len={b.Length}\n");
            string h = Convert.ToHexStringLower(b.ToArray());
            for (int i = 0; i < h.Length; i += 128)
            {
                sb.Append(h.AsSpan(i, Math.Min(128, h.Length - i))).Append('\n');
            }
        }
        Assert.Equal(Encoding.ASCII.GetString(Golden.Bytes("gvxsdk", "checkpointtar.txt")), sb.ToString());
    }
}
