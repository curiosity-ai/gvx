// Replays tests/golden/compressio (pkg/compressio).
//
// Go's compress/flate and zlib produce different DEFLATE bytes, so the C#
// compressed writer cannot match Go byte for byte (docs/port/divergences.md).
// The tests prove instead that C# decodes every Go stream with Go's read
// results, that C# streams have Go's framing and hash chain, and that a
// port of Go's inflater decodes every C# chunk. The uncompressed
// SimpleWriter output must equal Go's bytes.

using System.Buffers.Binary;
using System.Security.Cryptography;
using Gvx.Compressio;
using CReader = Gvx.Compressio.Reader;
using CWriter = Gvx.Compressio.Writer;

namespace Gvx.Tests;

public sealed class CompressioGoldenTests
{
    private const string Dir = "compressio";

    private sealed record StreamCase(string Name, string Kind, uint Chunk, byte[] Key, int Level, ulong Seed, int Len,
        int[] Writes, int[] Reads, string[] Tokens, string File)
    {
        public byte[] Data => StateData.Make(Len, Seed);

        public byte[] Stream => StateData.Stream(Dir, File);
    }

    private static byte[] Key(string s) => s == "-" ? [] : Convert.FromHexString(s);

    private static List<StreamCase> Cases() =>
    [
        .. Golden.Lines(Dir, "streams.txt").Select(line =>
        {
            string[] f = line.Split('\t');
            return new StreamCase(f[0], f[1], uint.Parse(f[2]), Key(f[3]), int.Parse(f[4]), ulong.Parse(f[5]), int.Parse(f[6]),
                StateData.Ints(f[7]), StateData.Ints(f[8]), f[9].Split(','), f[10]);
        }),
    ];

    private static VerifiableStream Open(string kind, byte[] stream, byte[] key) =>
        kind == "c" ? new CReader(new MemoryStream(stream), key) : new SimpleReader(new MemoryStream(stream), key);

    /// <summary>
    /// The error text C# gives for a Go error text. compress/flate names the
    /// offset of corrupt input; zlib does not report it.
    /// </summary>
    private static string Expected(string goErr) =>
        goErr.StartsWith("flate: corrupt input before offset ", StringComparison.Ordinal) ? "flate: corrupt input" : goErr;

    /// <summary>
    /// Replays Go read results: "n" is (n, nil), "n!" is (n, io.EOF), and
    /// "n?" is (n, error). A .NET stream gives (n, io.EOF) with n &gt; 0 as n,
    /// then 0. Returns the data read.
    /// </summary>
    private static byte[] Replay(string name, Stream r, int[] reads, string[] tokens, string err)
    {
        var data = new MemoryStream();
        for (int i = 0; i < tokens.Length; i++)
        {
            string t = tokens[i];
            if (t.Length == 0)
            {
                continue;
            }
            byte[] p = new byte[reads[i % reads.Length]];
            if (t.EndsWith('?'))
            {
                Assert.Equal("0?", t);
                IOException e = Assert.ThrowsAny<IOException>(() => r.Read(p));
                Assert.True(e.Message == Expected(err), $"{name} read {i}: want {Expected(err)}, got {e.Message}");
                return data.ToArray();
            }
            bool eof = t.EndsWith('!');
            int want = int.Parse(t.TrimEnd('!'));
            int got = r.Read(p);
            Assert.True(want == got, $"{name} read {i}: want {want}, got {got}");
            data.Write(p, 0, got);
            if (eof && want > 0)
            {
                Assert.Equal(0, r.Read(new byte[7]));
            }
        }
        return data.ToArray();
    }

    [Fact]
    public void ReadersDecodeGoStreamsWithGoReadResults()
    {
        int n = 0;
        foreach (StreamCase c in Cases())
        {
            using VerifiableStream r = Open(c.Kind, c.Stream, c.Key);
            byte[] got = Replay(c.Name, r, c.Reads, c.Tokens, "");
            Assert.True(got.AsSpan().SequenceEqual(c.Data), $"{c.Name}: data differs");
            r.Verify();
            n++;
        }
        Assert.True(n >= 25);
    }

    private static byte[] WriteCSharp(StreamCase c, int workers = 0)
    {
        var ms = new MemoryStream();
        Stream w = c.Kind == "c"
            ? (workers == 0 ? new CWriter(ms, c.Key, c.Chunk, c.Level, leaveOpen: true) : new CWriter(ms, c.Key, c.Chunk, c.Level, true, workers))
            : new SimpleWriter(ms, c.Key, c.Chunk, leaveOpen: true);
        byte[] data = c.Data;
        for (int off = 0, i = 0; off < data.Length; i++)
        {
            int n = Math.Min(c.Writes[i % c.Writes.Length], data.Length - off);
            w.Write(data, off, n);
            off += n;
        }
        w.Dispose();
        return ms.ToArray();
    }

    [Fact]
    public void SimpleWriterMatchesGoBytes()
    {
        foreach (StreamCase c in Cases().Where(c => c.Kind == "s"))
        {
            byte[] got = WriteCSharp(c);
            Assert.True(got.AsSpan().SequenceEqual(c.Stream), $"{c.Name}: SimpleWriter output differs from Go");
        }
    }

    /// <summary>Splits a compressio stream into its header and chunk payloads, checking the hash chain.</summary>
    private static (byte[] Header, List<byte[]> Chunks) Frames(byte[] s, byte[] key)
    {
        int hdr = key.Length > 0 ? 36 : 4;
        byte[] last = s[4..hdr];
        var chunks = new List<byte[]>();
        int off = hdr;
        while (off < s.Length)
        {
            int l = (int)BinaryPrimitives.ReadUInt32BigEndian(s.AsSpan(off));
            byte[] packed = s[(off + 4)..(off + 4 + l)];
            chunks.Add(packed);
            off += 4 + l;
            if (key.Length > 0)
            {
                byte[] sum = HMACSHA256.HashData(key, (byte[])[.. packed, .. s.AsSpan(off - 4 - l, 4), .. last]);
                Assert.True(sum.AsSpan().SequenceEqual(s.AsSpan(off, 32)), "hash chain broken");
                last = sum;
                off += 32;
            }
        }
        return (s[..hdr], chunks);
    }

    /// <summary>Inflates one chunk with the port of Go's compress/flate decompressor.</summary>
    private static byte[] GoInflate(byte[] packed)
    {
        var inf = new Gvx.Oci.Inflater();
        inf.Reset(new Gvx.Oci.BufReader(new Gvx.Oci.StreamGoReader(new MemoryStream(packed)), 4096));
        var outp = new MemoryStream();
        byte[] buf = new byte[8192];
        while (true)
        {
            int n = inf.Read(buf, out Exception? err);
            outp.Write(buf, 0, n);
            if (err is not null)
            {
                Assert.Same(Gvx.Oci.GoIO.EOF, err);
                return outp.ToArray();
            }
        }
    }

    [Fact]
    public void CompressedWriterHasGoFramingAndGoDecodesIt()
    {
        foreach (StreamCase c in Cases().Where(c => c.Kind == "c"))
        {
            byte[] cs = WriteCSharp(c);
            (byte[] goHeader, List<byte[]> goChunks) = Frames(c.Stream, c.Key);
            (byte[] csHeader, List<byte[]> csChunks) = Frames(cs, c.Key);
            Assert.Equal(goHeader, csHeader);
            Assert.True(goChunks.Count == csChunks.Count, $"{c.Name}: {csChunks.Count} chunks, Go has {goChunks.Count}");
            byte[] data = c.Data;
            int off = 0;
            for (int i = 0; i < csChunks.Count; i++)
            {
                byte[] plain = GoInflate(csChunks[i]);
                Assert.Equal(i < csChunks.Count - 1 ? (int)c.Chunk : data.Length - off, plain.Length);
                Assert.True(plain.AsSpan().SequenceEqual(data.AsSpan(off, plain.Length)), $"{c.Name}: chunk {i} differs");
                // Go's own chunks decode with the same port, as a control.
                Assert.Equal(plain, GoInflate(goChunks[i]));
                off += plain.Length;
            }
            Assert.Equal(data.Length, off);

            // And the C# reader reads it back.
            using var r = new CReader(new MemoryStream(cs), c.Key);
            byte[] back = new byte[data.Length + 1];
            Assert.Equal(data.Length, r.ReadAtLeast(back, back.Length, throwOnEndOfStream: false));
            Assert.True(back.AsSpan(0, data.Length).SequenceEqual(data));
            r.Verify();
        }
    }

    [Fact]
    public void WorkerCountDoesNotChangeTheStream()
    {
        StreamCase c = Cases().Single(c => c.Name == "c-4096-key");
        byte[] one = WriteCSharp(c, workers: 1);
        Assert.Equal(one, WriteCSharp(c, workers: 2));
        Assert.Equal(one, WriteCSharp(c, workers: 9));
        Assert.Equal(one, WriteCSharp(c));
        foreach (int workers in new[] { 1, 3, 16 })
        {
            using var r = new CReader(new MemoryStream(one), c.Key, false, workers);
            var outp = new MemoryStream();
            r.CopyTo(outp, 777);
            Assert.Equal(c.Data, outp.ToArray());
        }
    }

    private static byte[] ApplyOps(byte[] s, string ops)
    {
        if (ops == "-")
        {
            return s;
        }
        var b = new List<byte>(s);
        foreach (string op in ops.Split(','))
        {
            switch (op[0])
            {
                case 'f':
                {
                    int[] a = [.. op[1..].Split(':').Select(int.Parse)];
                    b[a[0]] ^= (byte)a[1];
                    break;
                }
                case 'c':
                    b.RemoveRange(int.Parse(op[1..]), b.Count - int.Parse(op[1..]));
                    break;
                case 'a':
                    b.AddRange(Convert.FromHexString(op[1..]));
                    break;
                case 's':
                {
                    int[] a = [.. op[1..].Split(':').Select(int.Parse)];
                    byte[] x = [.. b];
                    b = [.. x[..a[0]], .. x[a[1]..a[2]], .. x[a[0]..a[1]], .. x[a[2]..]];
                    break;
                }
            }
        }
        return [.. b];
    }

    [Fact]
    public void DamagedStreamsFailLikeGo()
    {
        Dictionary<string, StreamCase> bases = Cases().ToDictionary(c => c.Name);
        int n = 0;
        foreach (string line in Golden.Lines(Dir, "errors.txt"))
        {
            // <name> <base> <kind> <key> <ops> <max reads> <reads> <tokens> <error> <verify error>
            string[] f = line.Split('\t');
            string name = f[0], kind = f[2], err = f[8], verr = f[9];
            byte[] key = Key(f[3]);
            byte[] s = ApplyOps(bases[f[1]].Stream, f[4]);
            int maxReads = int.Parse(f[5]);
            int[] reads = StateData.Ints(f[6]);
            string[] tokens = f[7].Split(',');
            if (f[7] == "new")
            {
                IOException e = Assert.ThrowsAny<IOException>(() => Open(kind, s, key));
                Assert.True(e.Message == err, $"{name}: want {err}, got {e.Message}");
                n++;
                continue;
            }
            using VerifiableStream r = Open(kind, s, key);
            if (f[7] == "*")
            {
                // Only the error is stable: read until it comes.
                IOException e = Assert.ThrowsAny<IOException>(() =>
                {
                    byte[] p = new byte[reads[0]];
                    for (int i = 0; i < maxReads; i++)
                    {
                        if (r.Read(p) == 0)
                        {
                            break;
                        }
                    }
                });
                Assert.True(e.Message == Expected(err), $"{name}: want {err}, got {e.Message}");
            }
            else
            {
                Replay(name, r, reads, tokens, err);
            }
            if (verr == "-")
            {
                r.Verify();
            }
            else
            {
                IOException e = Assert.ThrowsAny<IOException>(r.Verify);
                Assert.True(e.Message == Expected(verr), $"{name} Verify: want {verr}, got {e.Message}");
            }
            n++;
        }
        Assert.True(n > 40);
    }

    [Fact]
    public void WriterErrorsMatchGo()
    {
        foreach (string line in Golden.Lines(Dir, "writer_errors.txt"))
        {
            // <name> <chunk> <level> <len> <error> <hex output>
            string[] f = line.Split('\t');
            string name = f[0];
            uint chunk = uint.Parse(f[1]);
            int level = int.Parse(f[2]);
            var ms = new MemoryStream();
            if (name.StartsWith("level", StringComparison.Ordinal))
            {
                var w = new CWriter(ms, [], chunk, level, leaveOpen: true);
                byte[] data = StateData.Make(int.Parse(f[3]), 40);
                // The error surfaces at the first chunk, in Write or in Dispose.
                IOException e = Assert.ThrowsAny<IOException>(() =>
                {
                    w.Write(data);
                    w.Write(data);
                    w.Write(data);
                    w.Dispose();
                });
                Assert.Equal(f[4], e.Message);
                // The error is sticky until Dispose, which reports it once more.
                if (w.CanWrite)
                {
                    Assert.Equal(f[4], Assert.ThrowsAny<IOException>(() => w.Write(data)).Message);
                    Assert.Equal(f[4], Assert.ThrowsAny<IOException>(w.Dispose).Message);
                }
                Assert.Equal("unexpected EOF", Assert.ThrowsAny<IOException>(() => w.Write(data)).Message);
                Assert.Equal(f[5], Convert.ToHexStringLower(ms.ToArray()));
                continue;
            }
            Stream sw = name.StartsWith("simple", StringComparison.Ordinal)
                ? new SimpleWriter(ms, StateData.Make(32, 1), chunk, leaveOpen: true)
                : new CWriter(ms, [], chunk, level, leaveOpen: true);
            sw.Dispose();
            if (name.EndsWith("write-after-close", StringComparison.Ordinal))
            {
                Assert.Equal(f[4], Assert.ThrowsAny<IOException>(() => sw.Write([1])).Message);
            }
            else
            {
                // Go's second Close returns io.ErrUnexpectedEOF; Dispose is idempotent.
                Assert.Equal("unexpected EOF", f[4]);
                sw.Dispose();
            }
            if (f[5] != "-")
            {
                Assert.Equal(f[5], Convert.ToHexStringLower(ms.ToArray()));
            }
        }
    }

    [Fact]
    public void WritersCloseTheirOutputUnlessLeftOpen()
    {
        var a = new MemoryStream();
        new CWriter(a, [], 512, 1).Dispose();
        Assert.False(a.CanWrite);
        var b = new MemoryStream();
        new SimpleWriter(b, [1], 512).Dispose();
        Assert.False(b.CanWrite);
        var c = new MemoryStream();
        new CWriter(c, [], 512, 1, leaveOpen: true).Dispose();
        Assert.True(c.CanWrite);
    }

    [Fact]
    public void ParallelRoundTripWithRandomSizes()
    {
        var rnd = new Random(5);
        byte[] key = StateData.Make(32, 9);
        byte[] data = StateData.Make(3_000_000, 11);
        foreach (uint chunk in new uint[] { 1000, 65536, 1 << 20 })
        {
            var ms = new MemoryStream();
            using (var w = new CWriter(ms, key, chunk, 1, leaveOpen: true))
            {
                for (int off = 0; off < data.Length;)
                {
                    int n = Math.Min(rnd.Next(1, 300_000), data.Length - off);
                    w.Write(data, off, n);
                    off += n;
                }
            }
            ms.Position = 0;
            using var r = new CReader(ms, key);
            var outp = new MemoryStream();
            byte[] p = new byte[400_000];
            while (true)
            {
                int n = r.Read(p, 0, rnd.Next(1, p.Length));
                if (n == 0)
                {
                    break;
                }
                outp.Write(p, 0, n);
            }
            Assert.True(outp.ToArray().AsSpan().SequenceEqual(data));
            r.Verify();
        }
    }

    [Fact]
    public void ChunksBelowBytesMinReadRoundTripWithLargeWrites()
    {
        // Go corrupts these streams: with chunkSize < bytes.MinRead (512), a
        // Write that mixes inline and buffered chunks returns caller memory
        // to its buffer pool, and inline reads overrun their slots.
        byte[] data = StateData.Make(200_000, 12);
        foreach (uint chunk in new uint[] { 1, 100, 511 })
        {
            var ms = new MemoryStream();
            using (var w = new CWriter(ms, [7], chunk, 1, leaveOpen: true))
            {
                w.Write(data.AsSpan(0, 1));
                w.Write(data.AsSpan(1, 99));
                for (int off = 100; off < data.Length; off += 1000)
                {
                    w.Write(data.AsSpan(off, Math.Min(1000, data.Length - off)));
                }
            }
            ms.Position = 0;
            using var r = new CReader(ms, [7]);
            byte[] back = new byte[data.Length];
            r.ReadExactly(back);
            Assert.Equal(data, back);
            Assert.Equal(0, r.Read(new byte[1]));
            r.Verify();
        }
    }

    [Fact]
    public void SimpleStreamsDoNotAllocateInSteadyState()
    {
        byte[] key = StateData.Make(32, 3);
        byte[] chunk = StateData.Make(4096, 4);
        var w = new SimpleWriter(Stream.Null, key, 4096);
        w.Write(chunk);
        Assert.Equal(0, Alloc.Min(() =>
        {
            for (int i = 0; i < 20; i++)
            {
                w.Write(chunk);
                w.Write(chunk.AsSpan(0, 100));
            }
        }));

        var ms = new MemoryStream();
        using (var sw = new SimpleWriter(ms, key, 4096, leaveOpen: true))
        {
            for (int i = 0; i < 400; i++)
            {
                sw.Write(chunk);
            }
        }
        ms.Position = 0;
        var r = new SimpleReader(ms, key);
        byte[] p = new byte[1000];
        r.ReadExactly(p);
        Assert.Equal(0, Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                r.ReadExactly(p);
            }
        }));
    }

    [Fact]
    public void CompressedStreamsDoNotAllocateOnTheCallerInSteadyState()
    {
        byte[] key = StateData.Make(32, 3);
        byte[] data = StateData.Make(64 * 1024, 4);
        var w = new CWriter(Stream.Null, key, 16384, 1);
        for (int i = 0; i < 20; i++)
        {
            w.Write(data);
        }
        Assert.Equal(0, Alloc.Min(() =>
        {
            for (int i = 0; i < 10; i++)
            {
                w.Write(data);
            }
        }));
        w.Dispose();

        var ms = new MemoryStream();
        using (var cw = new CWriter(ms, key, 16384, 1, leaveOpen: true))
        {
            for (int i = 0; i < 200; i++)
            {
                cw.Write(data);
            }
        }
        ms.Position = 0;
        using var r = new CReader(ms, key);
        byte[] p = new byte[10000];
        for (int i = 0; i < 100; i++)
        {
            r.ReadExactly(p);
        }
        Assert.Equal(0, Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                r.ReadExactly(p);
            }
        }));
    }
}
