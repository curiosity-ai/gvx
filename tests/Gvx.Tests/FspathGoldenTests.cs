using Gvx.Fspath;
using Path = Gvx.Fspath.Path;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/fspath (pkg/fspath).</summary>
public sealed class FspathGoldenTests
{
    private static string Hex(ReadOnlySpan<byte> b) => b.IsEmpty ? "-" : Convert.ToHexStringLower(b);

    private static byte[] Unhex(string s) => s == "-" ? [] : Convert.FromHexString(s);

    private static string Go(bool b) => b ? "true" : "false";

    [Fact]
    public void ParseMatchesGo()
    {
        int n = 0;
        foreach (string line in Golden.Lines("fspath", "parse.txt"))
        {
            string[] f = line.Split(' ');
            byte[] pathname = Unhex(f[0]);
            Path p = Path.Parse(pathname);
            var comps = new List<string>();
            var oks = new List<string>();
            for (Iterator it = p.Begin; it.Ok(); it = it.Next())
            {
                comps.Add(Hex(it.Component));
                oks.Add(Go(it.NextOk()));
            }
            if (comps.Count == 0)
            {
                comps.Add("-");
                oks.Add("-");
            }
            string got = $"{f[0]} {Go(p.Absolute)} {Go(p.Dir)} {Go(p.HasComponents())} {string.Join(',', comps)} {string.Join(',', oks)} {Hex(p.ToByteString().Span)}";
            Assert.True(line == got, $"want {line}\n got {got}");
            n++;
        }
        Assert.Equal(3000, n);
    }

    [Fact]
    public void BuilderMatchesGo()
    {
        Builder b = default;
        string[] lines = Golden.Lines("fspath", "builder.txt");
        for (int i = 0; i < lines.Length; i += 2)
        {
            string[] f = lines[i].Split(' ');
            switch (f[0])
            {
                case "reset": b.Reset(); break;
                case "pc": b.PrependComponent(Unhex(f[1])); break;
                case "ps": b.PrependString(Unhex(f[1])); break;
                case "pb": b.PrependByte(byte.Parse(f[1])); break;
                case "as": b.AppendString(Unhex(f[1])); break;
                default: Assert.Fail($"unknown line {lines[i]}"); break;
            }
            string got = $"= {b.Len()} {Hex(b.Bytes())}";
            Assert.True(lines[i + 1] == got, $"line {i + 2}: want {lines[i + 1]}\n got {got}");
        }
    }

    [Fact]
    public void ParseAndIterateDoNotAllocate()
    {
        int total = 0;
        long allocated = Alloc.Min(() =>
        {
            ReadOnlySpan<byte> pathname = "//usr/lib//x86_64-linux-gnu/libc.so.6/"u8;
            total = 0;
            for (int i = 0; i < 100; i++)
            {
                Path p = Path.Parse(pathname);
                for (Iterator it = p.Begin; it.Ok(); it = it.Next())
                {
                    total += it.Component.Length;
                }
            }
        });
        Assert.Equal(0, allocated);
        Assert.Equal(100 * 31, total);
    }

    [Fact]
    public void BuilderReuseDoesNotAllocate()
    {
        Builder b = default;
        b.PrependComponent("warmup-component-name"u8);
        b.Reset();
        long allocated = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                b.Reset();
                b.PrependComponent("libc.so.6"u8);
                b.PrependComponent("lib"u8);
                b.PrependComponent("usr"u8);
                b.PrependByte((byte)'/');
            }
        });
        Assert.Equal(0, allocated);
        Assert.True(b.Bytes().SequenceEqual("/usr/lib/libc.so.6"u8));
    }
}
