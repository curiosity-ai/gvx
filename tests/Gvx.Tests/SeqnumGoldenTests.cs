using Gvx.Tcpip.Seqnum;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/seqnum (pkg/tcpip/seqnum).</summary>
public sealed class SeqnumGoldenTests
{
    [Fact]
    public void MatchesGoVectors()
    {
        int n = 0;
        foreach (string line in Golden.Lines("seqnum", "vectors.txt"))
        {
            string[] f = line.Split(' ');
            var v = new Value(uint.Parse(f[0]));
            var w = new Value(uint.Parse(f[1]));
            var a = new Value(uint.Parse(f[2]));
            var b = new Value(uint.Parse(f[3]));
            var s = new Size(uint.Parse(f[4]));
            Value u = v;
            u.UpdateForward(s);
            string got = $"{v} {w} {a} {b} {s} {Go(v.LessThan(w))} {Go(v.LessThanEq(w))} {Go(v.InRange(a, b))} {Go(v.InWindow(a, s))} {v.Add(s)} {v.Size(w)} {u}";
            Assert.True(line == got, $"want {line}\n got {got}");
            n++;
        }
        Assert.Equal(4000, n);
    }

    [Fact]
    public void ComparesAcrossTheWrap()
    {
        var max = new Value(uint.MaxValue);
        Assert.True(max.LessThan(new Value(0)));
        Assert.False(new Value(0).LessThan(max));
        Assert.True(new Value(5).InWindow(max, new Size(10)));
    }

    private static string Go(bool b) => b ? "true" : "false";
}
