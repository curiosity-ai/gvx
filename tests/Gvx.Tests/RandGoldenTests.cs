namespace Gvx.Tests;

/// <summary>Replays tests/golden/rand (pkg/rand) over its fixed byte stream.</summary>
[Collection(ArchGlobalsCollection.Name)]
public sealed class RandGoldenTests
{
    [Fact]
    public void RngMatchesGoOverFixedStream()
    {
        byte[] stream = Golden.Bytes("rand", "stream.bin");
        var rng = Rand.RNG.From(new MemoryStream(stream, 0, 7000));
        int checkedOps = 0;
        var uuidStream = new MemoryStream(stream, 7000, stream.Length - 7000);
        foreach (string line in Golden.Lines("rand", "ops.txt"))
        {
            string[] f = line.Split(' ', 3);
            string got = f[0] switch
            {
                "u16" => $"u16 {rng.Uint16()}",
                "u32" => $"u32 {rng.Uint32()}",
                "u64" => $"u64 {rng.Uint64()}",
                "i63" => $"i63 {rng.Int63()}",
                "i63n" => $"i63n {f[1]} {rng.Int63n(long.Parse(f[1]))}",
                "panic" => $"panic {f[1]} {Panic(rng, f[1])}",
                "uuid" => $"uuid {Uuid(uuidStream)}",
                _ => throw new InvalidDataException(line),
            };
            Assert.True(line == got, $"want {line}\n got {got}");
            checkedOps++;
        }
        Assert.Equal(923, checkedOps);
    }

    private static string Panic(Rand.RNG rng, string op)
    {
        try
        {
            switch (op)
            {
                case "i63n0": rng.Int63n(0); break;
                case "i63n-5": rng.Int63n(-5); break;
                case "u64":
                    // Drain the stream; the read after its end fails.
                    while (true)
                    {
                        rng.Uint64();
                    }
                default: throw new InvalidDataException(op);
            }
        }
        catch (ArgumentOutOfRangeException e)
        {
            return e.Message.Split(" (Parameter")[0];
        }
        catch (IOException e)
        {
            return e.Message;
        }
        return "-";
    }

    private static string Uuid(Stream s)
    {
        Stream saved = Rand.Reader;
        try
        {
            Rand.Reader = s;
            return Rand.UUID();
        }
        finally
        {
            Rand.Reader = saved;
        }
    }

    [Fact]
    public void HostReaderProducesVersion4Uuids()
    {
        string u = Rand.UUID();
        Assert.Matches("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", u);
        Assert.NotEqual(u, Rand.UUID());
        Rand.Init();
        long v = Rand.Int63n(10);
        Assert.InRange(v, 0, 9);
        Assert.True(Rand.Int63() >= 0);
    }

    [Fact]
    public void HostRngDoesNotAllocate()
    {
        _ = Rand.Uint64();
        long before = GC.GetAllocatedBytesForCurrentThread();
        ulong x = 0;
        for (int i = 0; i < 100; i++)
        {
            x ^= Rand.Uint64() ^ Rand.Uint32() ^ (ulong)Rand.Int63n(1000);
        }
        Assert.Equal(0, GC.GetAllocatedBytesForCurrentThread() - before);
        GC.KeepAlive(x);
    }
}
