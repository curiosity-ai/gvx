// Replays tests/golden/checkpoint, produced by oracle/golden_checkpoint.go.

using System.Text.Encodings.Web;
using System.Text.Json;
using Gvx.Sentry.Checkpoint;

namespace Gvx.Tests;

public sealed class CheckpointGoldenTests
{
    [Fact]
    public void ResourceIDMatchesGo()
    {
        ResourceID[] ids = [new("", ""), new("", "/a"), new("c", ""), new("c", "/x/y"), new("a:b", "é\"\n")];
        string[] lines = Golden.Lines("checkpoint", "resourceid.txt");
        Assert.Equal(ids.Length, lines.Length);
        var opts = new JsonSerializerOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
        for (int i = 0; i < ids.Length; i++)
        {
            ResourceID id = ids[i];
            string json = JsonSerializer.Serialize(id, opts);
            Assert.Equal(lines[i],
                $"{Cpuid.GoText.Quote(id.ContainerName)} {Cpuid.GoText.Quote(id.Path)} {(id.Ok() ? "true" : "false")} {Cpuid.GoText.Quote(id.ToString())} {json}");
        }
    }
}
