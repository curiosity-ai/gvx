// Replays tests/golden/statefile (pkg/state/statefile and the parts of
// encoding/json it uses). The Go oracle wrote the files inside a
// testing/synctest bubble, whose clock starts at 2000-01-01 00:00:00 UTC.

using System.Text;
using Gvx.Compressio;
using Gvx.State.Statefile;

namespace Gvx.Tests;

public sealed class StatefileGoldenTests
{
    private const string Dir = "statefile";

    private static readonly DateTimeOffset s_epoch = new(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static byte[] Key(string s) => s == "-" ? [] : Convert.FromHexString(s);

    /// <summary>Parses the map text of mapText in oracle/golden_statefile.go; null for "nil".</summary>
    private static Dictionary<string, string>? ParseMap(string s)
    {
        if (s == "nil")
        {
            return null;
        }
        var m = new Dictionary<string, string>(StringComparer.Ordinal);
        if (s == "{}")
        {
            return m;
        }
        foreach (string kv in s.Split(','))
        {
            string[] p = kv.Split('=');
            m[Encoding.UTF8.GetString(Convert.FromHexString(p[0]))] = Encoding.UTF8.GetString(Convert.FromHexString(p[1]));
        }
        return m;
    }

    /// <summary>Renders a map like mapText: entries sorted by UTF-8 key bytes.</summary>
    private static string MapText(IDictionary<string, string>? m)
    {
        if (m is null)
        {
            return "nil";
        }
        if (m.Count == 0)
        {
            return "{}";
        }
        return string.Join(",", m
            .Select(kv => (K: Encoding.UTF8.GetBytes(kv.Key), V: Encoding.UTF8.GetBytes(kv.Value)))
            .OrderBy(kv => kv.K, Comparer<byte[]>.Create((a, b) => a.AsSpan().SequenceCompareTo(b)))
            .Select(kv => Convert.ToHexStringLower(kv.K) + "=" + Convert.ToHexStringLower(kv.V)));
    }

    /// <summary>The offset of the data stream: magic, length, metadata, and hash.</summary>
    private static int DataOffset(byte[] file, bool keyed) =>
        16 + (int)System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(file.AsSpan(8)) + (keyed ? 32 : 0);

    [Fact]
    public void WriterMatchesGo()
    {
        int n = 0;
        foreach (string line in Golden.Lines(Dir, "statefiles.txt"))
        {
            // <name> <key> <metadata in> <sleep ns> <seed> <len> <write size> <metadata after> <error> <metadata read> <file>
            string[] f = line.Split('\t');
            string name = f[0];
            byte[] key = Key(f[1]);
            Dictionary<string, string>? meta = ParseMap(f[2]);
            var clock = new StateData.FixedClock(s_epoch.AddTicks(long.Parse(f[3]) / 100));
            byte[] data = StateData.Make(int.Parse(f[5]), ulong.Parse(f[4]));
            int writes = int.Parse(f[6]);
            byte[] goFile = StateData.Stream(Dir, f[10]);
            var ms = new MemoryStream();
            if (f[8] != "-")
            {
                StatefileException e = Assert.Throws<StatefileException>(() => Statefile.NewWriter(ms, key, meta, clock));
                Assert.Equal(f[8], e.Message);
                Assert.Equal(goFile, ms.ToArray());
                Assert.Equal(f[7], MapText(meta));
                n++;
                continue;
            }
            using (Stream w = Statefile.NewWriter(ms, key, meta, clock))
            {
                for (int off = 0; off < data.Length; off += writes)
                {
                    w.Write(data, off, Math.Min(writes, data.Length - off));
                }
            }
            byte[] cs = ms.ToArray();
            Assert.Equal(f[7], MapText(meta));
            bool flate = f[9].Contains(Convert.ToHexStringLower("flate-best-speed"u8), StringComparison.Ordinal);
            if (!flate)
            {
                Assert.True(cs.AsSpan().SequenceEqual(goFile), $"{name}: state file differs from Go");
            }
            else
            {
                // The metadata section and the compressio header match; the
                // DEFLATE bytes differ (see docs/port/divergences.md).
                int hdr = DataOffset(goFile, key.Length > 0) + 4 + (key.Length > 0 ? 32 : 0);
                Assert.True(cs.AsSpan(0, hdr).SequenceEqual(goFile.AsSpan(0, hdr)), $"{name}: header differs from Go");
            }
            n++;
        }
        Assert.Equal(11, n);
    }

    [Fact]
    public void ReaderReadsGoFiles()
    {
        foreach (string line in Golden.Lines(Dir, "statefiles.txt"))
        {
            string[] f = line.Split('\t');
            if (f[8] != "-")
            {
                continue;
            }
            byte[] key = Key(f[1]);
            byte[] data = StateData.Make(int.Parse(f[5]), ulong.Parse(f[4]));
            byte[] goFile = StateData.Stream(Dir, f[10]);
            using VerifiableStream r = Statefile.NewReader(new MemoryStream(goFile), key, out Dictionary<string, string> meta);
            Assert.Equal(f[9], MapText(meta));
            byte[] got = new byte[data.Length + 10];
            Assert.Equal(data.Length, r.ReadAtLeast(got, got.Length, throwOnEndOfStream: false));
            Assert.True(got.AsSpan(0, data.Length).SequenceEqual(data), $"{f[0]}: data differs");
            r.Verify();

            // C# files read back the same way.
            var ms = new MemoryStream();
            var clock = new StateData.FixedClock(s_epoch);
            using (Stream w = Statefile.NewWriter(ms, key, ParseMap(f[2]), clock))
            {
                w.Write(data);
            }
            using VerifiableStream r2 = Statefile.NewReader(new MemoryStream(ms.ToArray()), key, out Dictionary<string, string> meta2);
            meta["_timestamp"] = "2000-01-01 00:00:00 +0000 UTC";
            Assert.Equal(MapText(meta), MapText(meta2));
            byte[] back = new byte[data.Length + 10];
            Assert.Equal(data.Length, r2.ReadAtLeast(back, back.Length, throwOnEndOfStream: false));
            Assert.True(back.AsSpan(0, data.Length).SequenceEqual(data));
            r2.Verify();
        }
    }

    /// <summary>A stream that returns at most one byte per read (iotest.OneByteReader).</summary>
    private sealed class OneByteStream(byte[] b) : MemoryStream(b)
    {
        public override int Read(Span<byte> buffer) => base.Read(buffer[..Math.Min(1, buffer.Length)]);

        public override int Read(byte[] buffer, int offset, int count) => base.Read(buffer, offset, Math.Min(1, count));
    }

    [Fact]
    public void MetadataErrorsMatchGo()
    {
        int n = 0;
        foreach (string line in Golden.Lines(Dir, "metadata_errors.txt"))
        {
            // <name> <key> <mode> <hex input> <metadata> <error>
            string[] f = line.Split('\t');
            string name = f[0], mode = f[2], err = f[5];
            byte[] key = Key(f[1]);
            byte[] input = Convert.FromHexString(f[3]);
            Dictionary<string, string>? Run() => mode switch
            {
                "safe" => Statefile.Metadata(new MemoryStream(input), key),
                "unsafe" => Statefile.MetadataUnsafe(new MemoryStream(input)),
                "onebyte" => Statefile.Metadata(new OneByteStream(input), key),
                _ => Open(),
            };
            Dictionary<string, string>? Open()
            {
                using VerifiableStream r = Statefile.NewReader(new MemoryStream(input), key, out Dictionary<string, string> m);
                return m;
            }
            if (err == "-")
            {
                Assert.True(MapText(Run()) == f[4], $"{name}: want {f[4]}");
            }
            else
            {
                Exception e = Assert.ThrowsAny<Exception>(Run);
                string want = err.StartsWith("panic: ", StringComparison.Ordinal) ? err["panic: ".Length..] : err;
                Assert.True(e.Message == want, $"{name}: want {want}, got {e.Message}");
                if (err == Compressio.Compressio.ErrHashMismatch)
                {
                    Assert.IsType<CompressioException>(e);
                }
            }
            n++;
        }
        Assert.True(n > 30);
    }

    [Fact]
    public void JsonMarshalMatchesGo()
    {
        foreach (string line in Golden.Lines(Dir, "json_marshal.txt"))
        {
            string[] f = line.Split('\t');
            Dictionary<string, string> m = ParseMap(f[0])!;
            Assert.Equal(f[1], Convert.ToHexStringLower(GoJson.MarshalStringMap(m)));
        }
    }

    [Fact]
    public void JsonUnmarshalMatchesGo()
    {
        int n = 0;
        foreach (string line in Golden.Lines(Dir, "json_unmarshal.txt"))
        {
            string[] f = line.Split('\t');
            byte[] input = Convert.FromHexString(f[0]);
            Dictionary<string, string>? m = GoJson.UnmarshalStringMap(input, out string? err);
            string label = input.Length < 200 ? Encoding.UTF8.GetString(input) : $"{input.Length} bytes";
            Assert.True((err ?? "-") == f[2], $"{label}: want error {f[2]}, got {err}");
            Assert.True(MapText(m) == f[1], $"{label}: want {f[1]}, got {MapText(m)}");
            n++;
        }
        Assert.True(n > 100);
    }

    [Fact]
    public void TimestampFormatsLikeGo()
    {
        Assert.Equal("2000-01-01 00:00:00 +0000 UTC", Statefile.GoTimeString(s_epoch));
        Assert.Equal("2000-01-01 00:00:01.2345678 +0000 UTC", Statefile.GoTimeString(s_epoch.AddTicks(12345678)));
        Assert.Equal("2026-12-07 23:59:59.1 +0000 UTC", Statefile.GoTimeString(new DateTimeOffset(2026, 12, 8, 1, 59, 59, 100, TimeSpan.FromHours(2))));
    }

    [Fact]
    public void CompressionLevelsParseLikeGo()
    {
        Assert.Equal(CompressionLevel.FlateBestSpeed, Statefile.CompressionLevelFromString("flate-best-speed"));
        Assert.Equal(CompressionLevel.None, Statefile.CompressionLevelFromString("none"));
        Assert.Equal(CompressionLevel.None, Statefile.CompressionLevelFromString(""));
        Assert.Equal("flags set is invalid", Assert.Throws<StatefileException>(() => Statefile.CompressionLevelFromString("x")).Message);
        var m = new Dictionary<string, string>();
        Assert.Equal(CompressionLevel.None, Statefile.CompressionLevelFromMetadata(m));
        Assert.Equal("none", m["compression"]);
        Assert.Equal("flate-best-speed", CompressionLevel.FlateBestSpeed.ToMetadata()["compression"]);
    }
}
