namespace Gvx.Tests;

/// <summary>The data generator of stateData in oracle/golden_compressio.go.</summary>
internal static class StateData
{
    private const string Line = "lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do\n";

    /// <summary>64-byte lines: every fourth line is pseudo-random, the rest repeat a text line.</summary>
    public static byte[] Make(int n, ulong seed)
    {
        byte[] b = new byte[n];
        ulong x = seed * 0x9E3779B97F4A7C15 + 1;
        for (int i = 0; i < b.Length; i++)
        {
            if ((i >> 6) % 4 == 0)
            {
                x = x * 6364136223846793005 + 1442695040888963407;
                b[i] = (byte)(x >> 56);
            }
            else
            {
                b[i] = (byte)Line[i & 63];
            }
        }
        return b;
    }

    /// <summary>Reads a golden stream file, unzipping .gz files.</summary>
    public static byte[] Stream(string dir, string file) =>
        file.EndsWith(".gz", StringComparison.Ordinal) ? Golden.Gunzip(dir, file) : Golden.Bytes(dir, file);

    /// <summary>Parses a comma-separated list of ints.</summary>
    public static int[] Ints(string s) => [.. s.Split(',').Select(int.Parse)];

    /// <summary>A TimeProvider stopped at a fixed time.</summary>
    public sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
