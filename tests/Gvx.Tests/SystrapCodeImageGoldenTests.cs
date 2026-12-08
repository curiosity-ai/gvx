// Replays tests/golden/systrap/code_image.txt (oracle/systrapshadow/emit_small.go)
// for code_image_xplat.go of pkg/sentry/platform/systrap.

using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Gvx.Sentry.Platform.Systrap;

namespace Gvx.Tests;

public sealed class SystrapCodeImageGoldenTests
{
    private static ulong H(string s) => ulong.Parse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    // codeImageInput of emit_small.go.
    private static byte[] Input(string src, string mut, int arg)
    {
        byte[] b = src switch
        {
            "stub-amd64" => StubImage.Build(StubImage.PEMachineAMD64),
            "stub-arm64" => StubImage.Build(StubImage.PEMachineARM64),
            _ => File.ReadAllBytes(Path.GetFullPath(Path.Combine([Golden.PathOf(), "..", "..", ".references", .. src.Split('/')]))),
        };
        switch (mut)
        {
            case "trunc":
                b = b[..Math.Min(arg, b.Length)];
                break;
            case "noshdr":
                b.AsSpan(40, 8).Clear();
                b.AsSpan(60, 4).Clear();
                break;
            case "elfmachine":
                BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(18), (ushort)arg);
                break;
            case "pemachine":
                BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x44), (ushort)arg);
                break;
            case "peopt":
                BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x58), (ushort)arg);
                break;
            case "noexec":
                {
                    int phoff = (int)BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(32));
                    int phnum = BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(56));
                    for (int i = 0; i < phnum; i++)
                    {
                        b[phoff + (i * 56) + 4] &= 0xfe;
                    }
                    break;
                }
        }
        return b;
    }

    [Fact]
    public void CodeImage()
    {
        string[] lines = Golden.Lines("systrap", "code_image.txt");
        var o = new List<string>();
        Gvx.Sentry.Platform.Systrap.CodeImage? ci = null;
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "image":
                    {
                        ci = Gvx.Sentry.Platform.Systrap.CodeImage.Parse(Input(f[1], f[2], int.Parse(f[3], CultureInfo.InvariantCulture)), false, out _);
                        var sb = new StringBuilder($"image {f[1]} {f[2]} {f[3]}");
                        if (ci is null)
                        {
                            sb.Append(" err");
                        }
                        else
                        {
                            sb.Append(" loads").Append(string.Concat(ci.Loads.Select(l => $" {l.Vaddr:x}:{l.Off:x}:{l.Filesz:x}")));
                            sb.Append(" exec").Append(string.Concat(ci.Exec.Select(s => $" {s.Lo:x}-{s.Hi:x}")));
                        }
                        o.Add(sb.ToString());
                        break;
                    }
                case "bias":
                    {
                        ulong @base = H(f[1]), off = H(f[2]);
                        bool ok = ci!.Bias(@base, off, out ulong bias);
                        var sb = new StringBuilder($"bias {f[1]} {f[2]} {bias:x} {(ok ? 1 : 0)}");
                        if (ok)
                        {
                            sb.Append(string.Concat(ci.CodeInRange(@base, Gvx.Sentry.Platform.Systrap.CodeImage.BlockSize, bias).Select(s => $" {s.Lo:x}-{s.Hi:x}")));
                        }
                        o.Add(sb.ToString());
                        break;
                    }
                case "scope":
                    {
                        bool all = f[1] == "1", none = f[2] == "1";
                        var s = new CodeScope(all, none, false, all || none ? null : [new(0x1000, 0x1800), new(0x1900, 0x2000)]);
                        o.Add($"scope {f[1]} {f[2]} {f[3]} {f[4]} {(s.ContainsRange(H(f[3]), H(f[4])) ? 1 : 0)} {(s.Proven() ? 1 : 0)}");
                        break;
                    }
                default:
                    Assert.Fail(line);
                    break;
            }
        }
        GoldenAssert.Lines(lines, o);
        var cache = new ImageCache();
        Assert.False(cache.Lookup(1, 2, out _));
        cache.Store(1, 2, null);
        Assert.True(cache.Lookup(1, 2, out Gvx.Sentry.Platform.Systrap.CodeImage? c));
        Assert.Null(c);
    }
}
