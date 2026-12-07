using Gvx.Tcpip.Hash.Jenkins;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/jenkins (pkg/tcpip/hash/jenkins).</summary>
public sealed class JenkinsGoldenTests
{
    [Fact]
    public void MatchesGoVectors()
    {
        byte[] input = Golden.Bytes("jenkins", "input.bin");
        int n = 0;
        foreach (string line in Golden.Lines("jenkins", "vectors.txt"))
        {
            string[] f = line.Split(' ');
            int off = int.Parse(f[0]);
            Sum32 s = default;
            int total = 0;
            if (f[1] != "-")
            {
                foreach (string k in f[1].Split(','))
                {
                    int len = int.Parse(k);
                    Assert.Equal(len, s.Write(input.AsSpan(off + total, len)));
                    total += len;
                }
            }
            byte[] sum = new byte[2 + Sum32.Size];
            "ab"u8.CopyTo(sum);
            s.Sum(sum.AsSpan(2));
            string got = $"{off} {f[1]} {s.Hash()} {Convert.ToHexStringLower(sum)}";
            Assert.True(line == got, $"want {line}\n got {got}");
            n++;
        }
        Assert.Equal(600, n);
    }

    [Fact]
    public void ResetAndSumKeepState()
    {
        Sum32 s = default;
        s.Write("hello"u8);
        uint h = s.Hash();
        Span<byte> b = stackalloc byte[4];
        s.Sum(b);
        Assert.Equal(h, s.Hash());
        s.Reset();
        Assert.Equal(0u, s.Hash());
    }

    [Fact]
    public void WriteDoesNotAllocate()
    {
        byte[] data = new byte[1500];
        Sum32 s = default;
        s.Write(data);
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 100; i++)
        {
            s.Write(data);
        }
        _ = s.Hash();
        Assert.Equal(0, GC.GetAllocatedBytesForCurrentThread() - before);
    }
}
