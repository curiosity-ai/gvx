using System.Security.Cryptography;
using System.Text;

namespace Gvx.Tests;

/// <summary>Replays the pkg/bitmap operation trace in tests/golden/bitmap.</summary>
public sealed class BitmapGoldenTests
{
    [Fact]
    public void ReplaysGoTrace()
    {
        Bitmap b = default;
        int states = 0;
        foreach (string line in Golden.Lines("bitmap", "trace.txt"))
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "new": b = new Bitmap(uint.Parse(f[1])); break;
                case "add": b.Add(uint.Parse(f[1])); break;
                case "remove": b.Remove(uint.Parse(f[1])); break;
                case "clear": b.ClearRange(uint.Parse(f[1]), uint.Parse(f[2])); break;
                case "flip": b.FlipRange(uint.Parse(f[1]), uint.Parse(f[2])); break;
                case "grow": Assert.True(b.TryGrow(uint.Parse(f[1]))); break;
                case "reset": b.Reset(); break;
                case "clone": b = b.Clone(); break;
                case "=":
                    CheckState(b, f, line);
                    states++;
                    break;
                case "e":
                {
                    uint start = uint.Parse(f[1]), end = uint.Parse(f[2]);
                    int limit = int.Parse(f[3]);
                    var got = new List<uint>();
                    b.ForEach(start, end, i =>
                    {
                        got.Add(i);
                        return got.Count < limit;
                    });
                    string want = string.Join(' ', f.Skip(4).Where(s => s.Length > 0));
                    Assert.True(want == string.Join(' ', got), line);
                    break;
                }
                default:
                    Assert.Fail($"unknown line {line}");
                    break;
            }
        }
        Assert.True(states > 4000);
    }

    private static void CheckState(Bitmap b, string[] f, string line)
    {
        uint q = uint.Parse(f[7]);
        string fz = b.TryFirstZero(q, out uint z) ? z.ToString() : "-1";
        string fo = b.TryFirstOne(q, out uint o) ? o.ToString() : "-1";
        var sb = new StringBuilder();
        foreach (uint v in b.ToSlice())
        {
            sb.Append(v).Append(',');
        }
        string hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(sb.ToString())))[..16];
        string got = $"= {b.GetNumOnes()} {b.Minimum()} {b.Maximum()} {b.Size()} {fz} {fo} {q} {hash}";
        Assert.True(line == got, $"want {line}\n got {got}");
    }

    [Fact]
    public void FlipRangeEndingAtSizeThrowsLikeGoPanics()
    {
        var b = new Bitmap(128);
        Assert.Throws<IndexOutOfRangeException>(() => b.FlipRange(70, 128));
    }

    [Fact]
    public void ZeroValueBitmapGrowsOnAdd()
    {
        Bitmap b = default;
        Assert.True(b.IsEmpty());
        b.Add(130);
        Assert.Equal(192, b.Size());
        Assert.Equal(130u, b.Minimum());
        Assert.Equal([130u], b.ToSlice());
    }

    [Fact]
    public void StructVisitorDoesNotAllocate()
    {
        var b = new Bitmap(4096);
        for (uint i = 0; i < 4096; i += 3)
        {
            b.Add(i);
        }
        var v = new CountVisitor();
        b.ForEach(0, 4096, ref v);
        long before = GC.GetAllocatedBytesForCurrentThread();
        v = new CountVisitor();
        b.ForEach(0, 4096, ref v);
        Assert.Equal(0, GC.GetAllocatedBytesForCurrentThread() - before);
        Assert.Equal(1366, v.Count);
    }

    private struct CountVisitor : IBitVisitor
    {
        public int Count;

        public bool Visit(uint index)
        {
            Count++;
            return true;
        }
    }
}
