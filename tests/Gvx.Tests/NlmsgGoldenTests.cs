using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Gvx.Abi;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Sentry.State;
using static Gvx.Tests.BpfGoldenTests;
using NlmsgPkg = Gvx.Sentry.Socket.Netlink.Nlmsg.Nlmsg;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/nlmsg and tests/golden/checkpointfiles.</summary>
public sealed class NlmsgGoldenTests
{
    private static string Hdr(NetlinkMessageHeader h) => $"{h.Length} {h.Type} {h.Flags} {h.Seq} {h.PortID}";

    private static NetlinkMessageHeader ParseHdr(string[] f, int at) => new()
    {
        Length = uint.Parse(f[at]),
        Type = ushort.Parse(f[at + 1]),
        Flags = ushort.Parse(f[at + 2]),
        Seq = uint.Parse(f[at + 3]),
        PortID = uint.Parse(f[at + 4]),
    };

    private static string Bool(bool b) => b ? "true" : "false";

    private static void Same(string want, string got, string context)
    {
        if (want != got)
        {
            Assert.Fail($"{context}\nwant {want}\n got {got}");
        }
    }

    [Fact]
    public void Build()
    {
        Message? m = null;
        MessageSet? set = null;
        int zIndex = 0;
        var nested = new NestedAttr();
        int cases = 0;
        foreach (string line in Golden.Lines("nlmsg", "build.txt"))
        {
            string[] f = line.Split(' ');
            bool inNested = f[0].StartsWith('n') && f[0] != "n";
            string op = inNested ? f[0][1..] : f[0];
            switch (op)
            {
                case "case":
                    m = null;
                    set = null;
                    zIndex = 0;
                    cases++;
                    break;
                case "M":
                    m = Message.NewMessage(ParseHdr(f, 1));
                    break;
                case "S":
                    set = MessageSet.NewMessageSet(int.Parse(f[1]), uint.Parse(f[2]));
                    set.Multi = bool.Parse(f[3]);
                    break;
                case "A":
                    m = set!.AddMessage(ParseHdr(f, 1));
                    break;
                case "P":
                    m!.Put(MemoryMarshal.Read<InterfaceInfoMessage>(Hex(f[1])));
                    break;
                case "a8" or "a16" or "a32" or "a64" or "ab" or "as":
                {
                    ushort t = ushort.Parse(f[1]);
                    switch (op)
                    {
                        case "a8":
                            if (inNested)
                            {
                                nested.PutAttr(t, NlmsgPkg.PutU8(byte.Parse(f[2])));
                            }
                            else
                            {
                                m!.PutAttr(t, NlmsgPkg.PutU8(byte.Parse(f[2])));
                            }
                            break;
                        case "a16":
                            if (inNested)
                            {
                                nested.PutAttr(t, NlmsgPkg.PutU16(ushort.Parse(f[2])));
                            }
                            else
                            {
                                m!.PutAttr(t, NlmsgPkg.PutU16(ushort.Parse(f[2])));
                            }
                            break;
                        case "a32":
                            if (inNested)
                            {
                                nested.PutAttr(t, NlmsgPkg.PutU32(uint.Parse(f[2])));
                            }
                            else
                            {
                                m!.PutAttr(t, NlmsgPkg.PutU32(uint.Parse(f[2])));
                            }
                            break;
                        case "a64":
                            if (inNested)
                            {
                                nested.PutAttr(t, NlmsgPkg.PutU64(ulong.Parse(f[2])));
                            }
                            else
                            {
                                m!.PutAttr(t, NlmsgPkg.PutU64(ulong.Parse(f[2])));
                            }
                            break;
                        case "ab":
                            if (inNested)
                            {
                                nested.PutAttrBytes(t, Hex(f[2]));
                            }
                            else
                            {
                                m!.PutAttrBytes(t, Hex(f[2]));
                            }
                            break;
                        default:
                            if (inNested)
                            {
                                nested.PutAttrString(t, Hex(f[2]).AsSpan());
                            }
                            else
                            {
                                m!.PutAttrString(t, Hex(f[2]).AsSpan());
                            }
                            break;
                    }
                    break;
                }
                case "N":
                    m!.PutNestedAttr(ushort.Parse(f[1]), nested);
                    nested = new NestedAttr();
                    break;
                case "Z":
                {
                    Message z = set is null ? m! : set.Messages[zIndex++];
                    ReadOnlyMemory<byte> bytes = z.Finalize();
                    Same(line, $"Z {Hdr(z.Header())} {Hex(bytes.Span)}", $"case {cases}");
                    Assert.True(z.Buffer().Span.SequenceEqual(bytes.Span));
                    break;
                }
                case "X":
                {
                    int n = int.Parse(f[1]);
                    var x = Message.NewMessage(new NetlinkMessageHeader { Type = 1 });
                    string got;
                    try
                    {
                        x.PutAttrBytes(7, new byte[n]);
                        got = $"X {n} ok {Convert.ToHexStringLower(SHA256.HashData(x.Finalize().Span))}";
                    }
                    catch (InvalidOperationException e)
                    {
                        got = $"X {n} panic {e.Message}";
                    }
                    Same(line, got, "PutAttr limit");
                    break;
                }
                case "Y":
                {
                    int n = int.Parse(f[1]);
                    var y = Message.NewMessage(new NetlinkMessageHeader { Type = 2 });
                    y.PutAttrString(9, new string('x', n));
                    Same(line, $"Y {n} {Convert.ToHexStringLower(SHA256.HashData(y.Finalize().Span))}", "PutAttrString wrap");
                    break;
                }
                default:
                    Assert.Fail($"unknown line {line}");
                    break;
            }
        }
        Assert.Equal(404, cases);
    }

    [Fact]
    public void Parse()
    {
        var got = new List<string>();
        var want = new List<string>();
        foreach (string line in Golden.Lines("nlmsg", "parse.txt"))
        {
            want.Add(line);
            if (!line.StartsWith("buf ", StringComparison.Ordinal))
            {
                continue;
            }
            got.Add(line);
            ReadOnlyMemory<byte> rest = Hex(line[4..]);
            while (!rest.IsEmpty)
            {
                if (!NlmsgPkg.ParseMessage(rest, out Message? m, out ReadOnlyMemory<byte> next))
                {
                    got.Add("pm fail");
                    break;
                }
                got.Add($"pm ok {Hdr(m!.Header())} {Hex(m.Buffer().Span)} {Hex(next.Span)}");
                rest = next;
                InterfaceInfoMessage info = default;
                bool gd = m.GetData(ref info, out AttrsView attrs);
                got.Add(gd ? $"gd ok {Hex(MemoryMarshal.AsBytes(new ReadOnlySpan<InterfaceInfoMessage>(in info)))} {Hex(attrs.Bytes.Span)}" : "gd fail");
                byte one = 0;
                got.Add(m.GetData(ref one, out AttrsView attrs1) ? $"g1 ok {one} {Hex(attrs1.Bytes.Span)}" : "g1 fail");
                if (!gd)
                {
                    continue;
                }
                AttrsView v = attrs;
                while (!v.Empty())
                {
                    if (!v.ParseFirst(out NetlinkAttrHeader h, out ReadOnlyMemory<byte> value, out AttrsView nv))
                    {
                        got.Add("pf fail");
                        break;
                    }
                    got.Add($"pf ok {h.Length} {h.Type} {Hex(value.Span)} {Hex(nv.Bytes.Span)}");
                    v = nv;
                }
                if (!attrs.Parse(out Dictionary<ushort, BytesView>? parsed))
                {
                    got.Add("pa fail");
                    continue;
                }
                string parts = parsed!.Count == 0 ? "-" : string.Join(",", parsed.OrderBy(kv => kv.Key).Select(kv => $"{kv.Key}={Hex(kv.Value.Memory.Span)}"));
                got.Add($"pa ok {parts}");
            }
        }
        for (int i = 0; i < Math.Min(want.Count, got.Count); i++)
        {
            Same(want[i], got[i], $"line {i + 1}");
        }
        Assert.Equal(want.Count, got.Count);
    }

    [Fact]
    public void Views()
    {
        static string Opt<T>(bool ok, T v) => ok ? $"{v}" : "-";
        foreach (string line in Golden.Lines("nlmsg", "views.txt"))
        {
            string[] f = line.Split(' ');
            string got;
            switch (f[0])
            {
                case "v":
                {
                    var v = new BytesView(Hex(f[1]));
                    got = $"v {f[1]} {Hex(v.ToByteString().Span)} " +
                        $"{Opt(v.TryUint8(out byte u8), u8)} {Opt(v.TryUint16(out ushort u16), u16)} {Opt(v.TryUint32(out uint u32), u32)} {Opt(v.TryUint64(out ulong u64), u64)} " +
                        $"{Opt(v.TryInt8(out sbyte i8), i8)} {Opt(v.TryInt16(out short i16), i16)} {Opt(v.TryInt32(out int i32), i32)} {Opt(v.TryInt64(out long i64), i64)}";
                    break;
                }
                case "r":
                {
                    var v = new BytesView(Hex(f[1]));
                    bool ok = v.Retrieve(long.Parse(f[2]), out ReadOnlyMemory<byte> r);
                    got = $"r {f[1]} {f[2]} {Bool(ok)} {Hex(r.Span)}";
                    break;
                }
                case "x":
                {
                    var v = new BytesView(Hex(f[1]));
                    bool ok = v.Extract(long.Parse(f[2]), out ReadOnlyMemory<byte> r);
                    got = $"x {f[1]} {f[2]} {Bool(ok)} {Hex(r.Span)} {Hex(v.Memory.Span)}";
                    break;
                }
                case "h":
                {
                    bool ok = NlmsgPkg.PeekHeader(Hex(f[1]), out NetlinkMessageHeader h);
                    got = $"h {f[1]} {Bool(ok)} {Hdr(h)}";
                    break;
                }
                case "o":
                {
                    ulong x = ulong.Parse(f[1]);
                    got = $"o {x} {NlmsgPkg.NetToHostU16((ushort)x)} {NlmsgPkg.NetToHostU32((uint)x)} {NlmsgPkg.NetToHostU64(x)} " +
                        $"{NlmsgPkg.HostToNetU16((ushort)x)} {NlmsgPkg.HostToNetU32((uint)x)} {NlmsgPkg.HostToNetU64(x)}";
                    break;
                }
                default:
                    Assert.Fail($"unknown line {line}");
                    return;
            }
            Same(line, got, "views");
        }
    }

    [Fact]
    public void BuildDoesNotTouchParsedSource()
    {
        // Go appends into the parsed buffer's spare capacity; the port copies first.
        byte[] src = new byte[40];
        BitConverter.TryWriteBytes(src, 16u);
        Assert.True(NlmsgPkg.ParseMessage(src, out Message? m, out ReadOnlyMemory<byte> rest));
        Assert.Equal(24, rest.Length);
        m!.PutAttr(1, 0xffffffffu);
        Assert.Equal(16 + 8, m.Finalize().Length);
        Assert.All(src.AsSpan(16).ToArray(), b => Assert.Equal(0, b));
    }

    [Fact]
    public void MessageSetClear()
    {
        var set = MessageSet.NewMessageSet(-1, 7);
        set.Multi = true;
        Message m = set.AddMessage(new NetlinkMessageHeader { Type = 3, Flags = 1 });
        Assert.Equal((ushort)(1 | Linux.NLM_F_MULTI), m.Header().Flags);
        Assert.Equal(uint.MaxValue, m.Header().PortID);
        set.Clear();
        Assert.Empty(set.Messages);
    }

    [Fact]
    public void CheckpointFileNames()
    {
        var consts = new Dictionary<string, string>
        {
            ["PagesMetadataFileName"] = CheckpointFiles.PagesMetadataFileName,
            ["PagesFileName"] = CheckpointFiles.PagesFileName,
            ["StateFileName"] = CheckpointFiles.StateFileName,
            ["FSCheckpointDir"] = CheckpointFiles.FSCheckpointDir,
            ["FSCheckpointManifestFileName"] = CheckpointFiles.FSCheckpointManifestFileName,
            ["FSCheckpointMultiTarFileName"] = CheckpointFiles.FSCheckpointMultiTarFileName,
        };
        int n = 0;
        foreach (string line in Golden.Lines("checkpointfiles", "vectors.txt"))
        {
            string[] f = line.Split(' ');
            if (f[0] == "c")
            {
                Assert.Equal(System.Text.Encoding.UTF8.GetString(Hex(f[2])), consts[f[1]]);
                continue;
            }
            ByteString got = CheckpointFiles.PrefixFileName(new ByteString(Hex(f[1])), new ByteString(Hex(f[2])));
            Assert.Equal(f[3], Hex(got.Span));
            string? sp = TryUtf8(Hex(f[1])), sn = TryUtf8(Hex(f[2]));
            if (sp is not null && sn is not null)
            {
                Assert.Equal(f[3], Hex(System.Text.Encoding.UTF8.GetBytes(CheckpointFiles.PrefixFileName(sp, sn))));
            }
            n++;
        }
        Assert.Equal(40, n);
    }

    private static string? TryUtf8(byte[] b)
    {
        try
        {
            return new System.Text.UTF8Encoding(false, true).GetString(b);
        }
        catch (System.Text.DecoderFallbackException)
        {
            return null;
        }
    }
}
