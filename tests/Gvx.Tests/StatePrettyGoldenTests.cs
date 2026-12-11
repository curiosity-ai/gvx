// Differential tests for pkg/state/pretty against output of the Go printer.

using System.Text;
using Gvx.State;
using Gvx.State.Pretty;
using Xunit;

namespace Gvx.Tests;

public sealed class StatePrettyGoldenTests
{
    private const string Dir = "state";

    private static string Print(byte[] stream, bool html)
    {
        var w = new StringWriter { NewLine = "\n" };
        using var r = new MemoryStream(stream);
        if (html)
        {
            Pretty.PrintHtml(w, r);
        }
        else
        {
            Pretty.PrintText(w, r);
        }
        return w.ToString();
    }

    private static string Want(string file) => Encoding.UTF8.GetString(Golden.Bytes(Dir, file));

    [Fact]
    public void GraphsPrintLikeGo()
    {
        int n = 0;
        foreach (string line in Golden.Lines(Dir, "graphs.txt"))
        {
            string[] f = line.Split('\t');
            Assert.Equal(Want($"pretty_{f[0]}.txt"), Print(Convert.FromHexString(f[1]), html: false));
            n++;
        }
        Assert.True(n >= 14);
    }

    [Fact]
    public void RegionsPrintLikeGo()
    {
        byte[] regions = Golden.Bytes(Dir, "regions.bin");
        Assert.Equal(Want("pretty_regions.txt"), Print(regions, html: false));
        Assert.Equal(Want("pretty_regions.html"), Print(regions, html: true));
    }

    [Fact]
    public void EmptyGraphRegionsFail()
    {
        var raw = new MemoryStream();
        Gvx.State.Wire.Wire.SaveUint(new Gvx.State.Wire.Writer(raw), (1UL << 63) | (1UL << 62));
        Assert.Equal("state data truncated", Assert.Throws<StateException>(() => Print(raw.ToArray(), html: false)).Root);
    }
}
