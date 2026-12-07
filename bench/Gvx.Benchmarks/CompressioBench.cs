// C# twin of oracle/bench_compressio_test.go: compressed and uncompressed
// checkpoint streams.
using BenchmarkDotNet.Attributes;
using Gvx.Compressio;
using CReader = Gvx.Compressio.Reader;
using CWriter = Gvx.Compressio.Writer;

namespace Gvx.Benchmarks;

internal static class StateBenchData
{
    private const string Line = "lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do\n";

    /// <summary>The stateData generator of oracle/golden_compressio.go.</summary>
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

    /// <summary>Any 32-byte key; HMAC cost does not depend on it.</summary>
    public static readonly byte[] Key = Make(32, 77);
}

[Config(typeof(PortConfig))]
public class CompressioBench
{
    private const int Len = 4 << 20;

    private readonly byte[] _data = StateBenchData.Make(Len, 1);
    private readonly byte[] _p = new byte[64 << 10];
    private byte[] _stream = [];

    [Params("flate", "simple")]
    public string Case { get; set; } = "";

    private Stream NewWriter(Stream output) => Case == "flate"
        ? new CWriter(output, StateBenchData.Key, 1 << 20, 1, leaveOpen: true)
        : new SimpleWriter(output, StateBenchData.Key, 1 << 20, leaveOpen: true);

    [GlobalSetup]
    public void Setup()
    {
        var ms = new MemoryStream();
        using (Stream w = NewWriter(ms))
        {
            w.Write(_data);
        }
        _stream = ms.ToArray();
    }

    [Benchmark(Description = "CompressioWrite")]
    public void Write()
    {
        using Stream w = NewWriter(Stream.Null);
        w.Write(_data);
    }

    [Benchmark(Description = "CompressioRead")]
    public int Read()
    {
        var src = new MemoryStream(_stream, writable: false);
        using VerifiableStream r = Case == "flate"
            ? new CReader(src, StateBenchData.Key)
            : new SimpleReader(src, StateBenchData.Key);
        int total = 0;
        int n;
        while ((n = r.Read(_p)) > 0)
        {
            total += n;
        }
        if (total != Len)
        {
            throw new InvalidOperationException("short read");
        }
        return total;
    }
}
