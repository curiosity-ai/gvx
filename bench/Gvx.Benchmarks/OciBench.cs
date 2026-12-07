// C# twin of oracle/bench_oci_test.go: compile tar layers to EROFS in memory.
using System.Formats.Tar;
using System.IO.Compression;
using BenchmarkDotNet.Attributes;
using Gvx.Oci;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class OciBench
{
    private const string Line = "lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do\n";

    private byte[] _in = [];
    private readonly MemoryImageFile _img = new();

    [Params("SmallFiles/raw", "SmallFiles/gzip", "SmallFiles/zstd", "LargeFiles/raw", "LargeFiles/gzip", "LargeFiles/zstd")]
    public string Case { get; set; } = "";

    /// <summary>Same generator as benchFill in the Go benchmark.</summary>
    private static void Fill(Span<byte> p, ulong seed)
    {
        ulong x = seed * 0x9E3779B97F4A7C15 + 1;
        for (int i = 0; i < p.Length; i++)
        {
            if ((i >> 6) % 4 == 0)
            {
                x = x * 6364136223846793005 + 1442695040888963407;
                p[i] = (byte)(x >> 56);
            }
            else
            {
                p[i] = (byte)Line[i & 63];
            }
        }
    }

    private static byte[] Layer(string shape)
    {
        var buf = new MemoryStream();
        var mt = DateTimeOffset.FromUnixTimeSeconds(1700000000);
        byte[] data = new byte[8 << 20];
        using (var tw = new TarWriter(buf, TarEntryFormat.Ustar, leaveOpen: true))
        {
            void Add(TarEntryType type, string name, UnixFileMode mode, int n)
            {
                var e = new UstarTarEntry(type, name) { Mode = mode, ModificationTime = mt };
                if (type == TarEntryType.RegularFile)
                {
                    e.DataStream = new MemoryStream(data, 0, n, writable: false);
                }
                tw.WriteEntry(e);
            }
            const UnixFileMode Dir = (UnixFileMode)0b111_101_101;
            const UnixFileMode Reg = (UnixFileMode)0b110_100_100;
            if (shape == "SmallFiles")
            {
                for (int d = 0; d < 40; d++)
                {
                    Add(TarEntryType.Directory, $"d{d:D2}/", Dir, 0);
                    for (int f = 0; f < 100; f++)
                    {
                        int i = d * 100 + f;
                        int n = i * 37 % 2048;
                        Fill(data.AsSpan(0, n), (ulong)i);
                        Add(TarEntryType.RegularFile, $"d{d:D2}/f{i:D4}", Reg, n);
                    }
                }
            }
            else
            {
                for (int i = 0; i < 4; i++)
                {
                    Fill(data, (ulong)i);
                    Add(TarEntryType.RegularFile, $"big{i}", Reg, data.Length);
                }
            }
        }
        return buf.ToArray();
    }

    private static byte[] Compress(byte[] raw, string codec)
    {
        if (codec == "raw")
        {
            return raw;
        }
        var buf = new MemoryStream();
        using (Stream z = codec == "gzip"
            ? new GZipStream(buf, CompressionLevel.Optimal, leaveOpen: true)
            : new ZstandardStream(buf, CompressionLevel.Optimal, leaveOpen: true))
        {
            z.Write(raw);
        }
        return buf.ToArray();
    }

    [GlobalSetup]
    public void Setup()
    {
        string[] parts = Case.Split('/');
        _in = Compress(Layer(parts[0]), parts[1]);
    }

    [Benchmark(Description = "Oci/Compile")]
    public long Compile()
    {
        _img.Reset();
        using var src = new MemoryStream(_in, writable: false);
        return Oci.Oci.CompileTarToEROFS(src, _img).TotalBytes;
    }
}
