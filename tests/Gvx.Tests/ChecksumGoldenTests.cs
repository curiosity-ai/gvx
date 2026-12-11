using Gvx.Tcpip;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/checksum produced by pkg/tcpip/checksum.</summary>
public sealed class ChecksumGoldenTests
{
    private static readonly byte[] s_input = Golden.Bytes("checksum", "input.bin");

    [Fact]
    public void MatchesGoVectors()
    {
        int checkedCount = 0;
        foreach (string line in Golden.Lines("checksum", "vectors.txt"))
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "c":
                {
                    int off = int.Parse(f[1]), n = int.Parse(f[2]);
                    ushort init = ushort.Parse(f[3]), want = ushort.Parse(f[4]);
                    Assert.True(want == Checksum.Calculate(s_input.AsSpan(off, n), init), line);
                    break;
                }
                case "k":
                {
                    int off = int.Parse(f[1]);
                    ushort want = ushort.Parse(f[4]);
                    var c = new Checksumer();
                    int pos = off;
                    foreach (string s in f[3].Split(','))
                    {
                        int n = int.Parse(s);
                        c.Add(s_input.AsSpan(pos, n));
                        pos += n;
                    }
                    Assert.True(want == c.Checksum(), line);
                    break;
                }
                case "m":
                    Assert.True(ushort.Parse(f[3]) == Checksum.Combine(ushort.Parse(f[1]), ushort.Parse(f[2])), line);
                    break;
                default:
                    Assert.Fail($"unknown line {line}");
                    break;
            }
            checkedCount++;
        }
        Assert.True(checkedCount > 1500);
    }

    [Fact]
    public void LargeBuffersMatchScalarReference()
    {
        // Exercise the 512-bit and 256-bit loops on every alignment and long lengths.
        var rng = new Random(42);
        byte[] buf = new byte[1 << 20];
        rng.NextBytes(buf);
        for (int off = 0; off < 70; off += 7)
        {
            foreach (int n in new[] { 128, 129, 255, 256, 4096 + 3, 1 << 19, (1 << 20) - off })
            {
                var span = buf.AsSpan(off, n);
                Assert.Equal(ScalarReference(span, 0x1234), Checksum.Calculate(span, 0x1234));
            }
        }
    }

    [Fact]
    public void AllOnesFoldsLikeGo()
    {
        // A sum that is a nonzero multiple of 0xffff must fold to 0xffff, not 0.
        Assert.Equal(0xffff, Checksum.Calculate(new byte[] { 0xff, 0xff }, 0));
        Assert.Equal(0xffff, Checksum.Calculate(new byte[] { 0xff, 0xff, 0, 0 }, 0));
        Assert.Equal(0, Checksum.Calculate([], 0));
        Assert.Equal(0, Checksum.Calculate(new byte[64], 0));
    }

    [Fact]
    public void ChecksumerOddContinuationWithEmptyBufferThrowsLikeGoPanics()
    {
        // Checksumer.Add skips empty buffers, so this only arises through the internal API.
        Assert.Throws<IndexOutOfRangeException>(() => Checksum.Calculate([], true, 0, out _));
    }

    /// <summary>Straight RFC 1071 big-endian word sum used as an independent oracle.</summary>
    private static ushort ScalarReference(ReadOnlySpan<byte> b, ushort initial)
    {
        ulong acc = initial;
        int i = 0;
        for (; i + 1 < b.Length; i += 2)
        {
            acc += (ulong)(b[i] << 8 | b[i + 1]);
        }
        if (i < b.Length)
        {
            acc += (ulong)b[i] << 8;
        }
        while (acc > 0xffff)
        {
            acc = (acc >> 16) + (acc & 0xffff);
        }
        return (ushort)acc;
    }
}
