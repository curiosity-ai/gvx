using System.Security.Cryptography;
using System.Text;

namespace Gvx.Tests;

/// <summary>Replays the pkg/buffer operation traces in tests/golden/buffer.</summary>
public sealed class BufferGoldenTests
{
    private static readonly byte[] s_data = Golden.Bytes("buffer", "data.bin");

    private static string Sha16(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(SHA256.HashData(b))[..16];

    private static ReadOnlySpan<byte> Data(string off, string n) => s_data.AsSpan(int.Parse(off), int.Parse(n));

    private static string State(int i, ref Buffer b)
    {
        var sb = new StringBuilder();
        sb.Append($"= {i} {b.Size} {Sha16(b.Flatten() ?? [])}");
        foreach (View v in b.AsViewList())
        {
            sb.Append($" {v._read}:{v._write}/{v.Capacity}/{v.ChunkRefs}");
        }
        return sb.ToString();
    }

    private static string ViewState(char tag, View v) =>
        $"{tag} {v._read} {v._write} {v.Capacity} {v.ChunkRefs} {Sha16(v.AsSlice())}";

    private static string Parts(List<string> parts) => "r " + string.Join(' ', parts);

    [Fact]
    public void ReplaysBufferTrace()
    {
        var bufs = new Buffer[4];
        string? want = null;
        int states = 0, results = 0;
        foreach (string line in Golden.Lines("buffer", "buffer.txt"))
        {
            string[] f = line.Split(' ');
            if (f[0] == "=")
            {
                int i = int.Parse(f[1]);
                string got = State(i, ref bufs[i]);
                Assert.True(line == got, $"want {line}\n got {got}");
                states++;
                continue;
            }
            if (f[0] == "r")
            {
                Assert.True(want == line, $"want {line}\n got {want}");
                want = null;
                results++;
                continue;
            }
            Assert.Null(want);
            int a = f[0] == "round" ? 0 : int.Parse(f[1]);
            ref Buffer b = ref bufs[a];
            switch (f[0])
            {
                case "round":
                    for (int k = 0; k < bufs.Length; k++)
                    {
                        bufs[k].Release();
                    }
                    break;
                case "append":
                case "prepend":
                {
                    View v = View.New(int.Parse(f[2]));
                    v.Write(Data(f[3], f[4]));
                    if (f[0] == "append")
                    {
                        b.Append(v);
                    }
                    else
                    {
                        b.Prepend(v);
                    }
                    break;
                }
                case "appendsz":
                    b.Append(View.NewSize(int.Parse(f[2])));
                    break;
                case "mkdata":
                    b.Release();
                    b = Buffer.MakeWithData(Data(f[2], f[3]));
                    break;
                case "mkview":
                {
                    View v = View.New(int.Parse(f[2]));
                    v.Write(Data(f[3], f[4]));
                    b.Release();
                    b = Buffer.MakeWithView(v);
                    break;
                }
                case "trim":
                    b.TrimFront(long.Parse(f[2]));
                    break;
                case "trunc":
                    b.Truncate(long.Parse(f[2]));
                    break;
                case "grow":
                    b.GrowTo(long.Parse(f[2]), bool.Parse(f[3]));
                    break;
                case "clone":
                case "deepclone":
                {
                    int j = int.Parse(f[2]);
                    bufs[j].Release();
                    bufs[j] = f[0] == "clone" ? b.Clone() : b.DeepClone();
                    break;
                }
                case "merge":
                    b.Merge(ref bufs[int.Parse(f[2])]);
                    break;
                case "release":
                    b.Release();
                    break;
                case "pullup":
                {
                    bool ok = b.TryPullUp(long.Parse(f[2]), int.Parse(f[3]), out ArraySegment<byte> seg);
                    want = $"r {(ok ? "true" : "false")} {seg.Count} {Sha16(seg)}";
                    break;
                }
                case "readat":
                {
                    var p = new byte[int.Parse(f[3])];
                    int n = b.ReadAt(p, long.Parse(f[2]), out bool eof);
                    want = $"r {n} {(eof ? "true" : "false")} {Sha16(p.AsSpan(0, n))}";
                    break;
                }
                case "subapply":
                case "apply":
                {
                    var parts = new List<string>();
                    void Fn(View v) => parts.Add($"{v.Size}:{Sha16(v.AsSlice())}");
                    if (f[0] == "apply")
                    {
                        b.Apply(Fn);
                    }
                    else
                    {
                        b.SubApply(long.Parse(f[2]), long.Parse(f[3]), Fn);
                    }
                    want = Parts(parts);
                    break;
                }
                case "checksum":
                    want = $"r {b.Checksum(long.Parse(f[2]))}";
                    break;
                case "read":
                {
                    var p = new byte[int.Parse(f[2])];
                    bool eof = p.Length > 0 && b.Size == 0;
                    BufferReader br = b.AsBufferReader();
                    int n = br.Read(p);
                    want = $"r {n} {(eof ? "true" : "false")} {Sha16(p.AsSpan(0, n))}";
                    break;
                }
                case "readbyte":
                    want = $"r {b.AsBufferReader().ReadByte()}";
                    break;
                case "writefrom":
                {
                    using var src = new MemoryStream(Data(f[3], f[4]).ToArray());
                    want = $"r {b.WriteFromReader(src, long.Parse(f[2]))}";
                    break;
                }
                case "readto":
                {
                    using var dst = new MemoryStream();
                    long n = b.ReadToWriter(dst, long.Parse(f[2]));
                    want = $"r {n} {Sha16(dst.ToArray())}";
                    break;
                }
                case "writeat":
                {
                    View v = b.AsViewList().Front!;
                    for (int k = int.Parse(f[2]); k > 0; k--)
                    {
                        v = v.Next!;
                    }
                    want = $"r {v.WriteAt(Data(f[4], f[5]), int.Parse(f[3]))}";
                    break;
                }
                default:
                    Assert.Fail($"unknown line {line}");
                    break;
            }
        }
        Assert.Null(want);
        for (int k = 0; k < bufs.Length; k++)
        {
            bufs[k].Release();
        }
        Assert.True(states > 5000, $"states {states}");
        Assert.True(results > 1500, $"results {results}");
    }

    [Fact]
    public void ReplaysViewTrace()
    {
        View? v = null, c = null;
        string? want = null;
        int states = 0;
        foreach (string line in Golden.Lines("buffer", "view.txt"))
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "=":
                {
                    string got = ViewState('=', v!);
                    Assert.True(line == got, $"want {line}\n got {got}");
                    states++;
                    continue;
                }
                case "c":
                {
                    string got = ViewState('c', c!);
                    Assert.True(line == got, $"want {line}\n got {got}");
                    continue;
                }
                case "r":
                    Assert.True(want == line, $"want {line}\n got {want}");
                    want = null;
                    continue;
            }
            Assert.Null(want);
            switch (f[0])
            {
                case "new":
                case "newsize":
                case "newdata":
                    c?.Release();
                    v?.Release();
                    c = null;
                    v = f[0] switch
                    {
                        "new" => View.New(int.Parse(f[1])),
                        "newsize" => View.NewSize(int.Parse(f[1])),
                        _ => View.NewWithData(Data(f[1], f[2])),
                    };
                    break;
                case "write":
                    want = $"r {v!.Write(Data(f[1], f[2]))}";
                    break;
                case "writeat":
                    want = $"r {v!.WriteAt(Data(f[2], f[3]), int.Parse(f[1]))}";
                    break;
                case "read":
                {
                    var p = new byte[int.Parse(f[1])];
                    bool eof = p.Length > 0 && v!.Size == 0;
                    int n = v!.Read(p);
                    want = $"r {n} {(eof ? "true" : "false")} {Sha16(p.AsSpan(0, n))}";
                    break;
                }
                case "readbyte":
                    want = $"r {v!.ReadByte()}";
                    break;
                case "readat":
                {
                    var p = new byte[int.Parse(f[2])];
                    int n = v!.ReadAt(p, int.Parse(f[1]));
                    want = $"r {n} {Sha16(p.AsSpan(0, n))}";
                    break;
                }
                case "trim":
                    v!.TrimFront(int.Parse(f[1]));
                    break;
                case "grow":
                    v!.Grow(int.Parse(f[1]));
                    break;
                case "caplen":
                    v!.CapLength(int.Parse(f[1]));
                    break;
                case "reset":
                    v!.Reset();
                    break;
                case "clone":
                    c?.Release();
                    c = v!.Clone();
                    break;
                case "unclone":
                    c!.Release();
                    c = null;
                    break;
                case "readfrom":
                {
                    using var src = new MemoryStream(Data(f[1], f[2]).ToArray());
                    want = $"r {v!.ReadFrom(src)}";
                    break;
                }
                case "writeto":
                {
                    using var dst = new MemoryStream();
                    long n = v!.WriteTo(dst);
                    want = $"r {n} {Sha16(dst.ToArray())}";
                    break;
                }
                default:
                    Assert.Fail($"unknown line {line}");
                    break;
            }
        }
        Assert.Null(want);
        c?.Release();
        v?.Release();
        Assert.True(states > 1500, $"states {states}");
    }
}
