using Gvx.Lisafs;

namespace Gvx.Tests;

/// <summary>Differential tests for the lisafs message codecs (oracle/golden_lisafs.go).</summary>
public class LisafsMessageGoldenTests
{
    private delegate string Decode(byte[] input);

    private static string Run<T>(byte[] input, T m)
        where T : IMessage
    {
        bool ok = m.CheckedUnmarshal(input, out int consumed);
        string s = $"{(ok ? "true" : "false")} {consumed}";
        if (!ok)
        {
            return s;
        }
        s += " " + Hex(Fill(m.SizeBytes(), b => m.MarshalBytes(b)));
        if (m is IFixedMessage f)
        {
            s += " " + Hex(Fill(f.SizeBytes(), b => f.MarshalUnsafe(b)));
        }
        return s;
    }

    private static byte[] Fill(int n, Func<byte[], int> marshal)
    {
        var b = new byte[n];
        Array.Fill(b, (byte)0xAA);
        marshal(b);
        return b;
    }

    private static string Hex(byte[] b) => Convert.ToHexStringLower(b);

    private static readonly Dictionary<string, Decode> s_types = new()
    {
        ["Statx"] = b => Run(b, new Statx()),
        ["ChannelResp"] = b => Run(b, new ChannelResp()),
        ["StatReq"] = b => Run(b, new StatReq()),
        ["SetStatReq"] = b => Run(b, new SetStatReq()),
        ["SetStatResp"] = b => Run(b, new SetStatResp()),
        ["OpenAtReq"] = b => Run(b, new OpenAtReq()),
        ["OpenAtResp"] = b => Run(b, new OpenAtResp()),
        ["OpenCreateAtResp"] = b => Run(b, new OpenCreateAtResp()),
        ["PReadReq"] = b => Run(b, new PReadReq()),
        ["PWriteResp"] = b => Run(b, new PWriteResp()),
        ["MkdirAtResp"] = b => Run(b, new MkdirAtResp()),
        ["MknodAtResp"] = b => Run(b, new MknodAtResp()),
        ["SymlinkAtResp"] = b => Run(b, new SymlinkAtResp()),
        ["LinkAtResp"] = b => Run(b, new LinkAtResp()),
        ["FStatFSReq"] = b => Run(b, new FStatFSReq()),
        ["StatFS"] = b => Run(b, new StatFS()),
        ["FAllocateReq"] = b => Run(b, new FAllocateReq()),
        ["ReadLinkAtReq"] = b => Run(b, new ReadLinkAtReq()),
        ["FlushReq"] = b => Run(b, new FlushReq()),
        ["ConnectReq"] = b => Run(b, new ConnectReq()),
        ["ConnectWithCredsReq"] = b => Run(b, new ConnectWithCredsReq()),
        ["BindAtResp"] = b => Run(b, new BindAtResp()),
        ["ListenReq"] = b => Run(b, new ListenReq()),
        ["AcceptReq"] = b => Run(b, new AcceptReq()),
        ["Getdents64Req"] = b => Run(b, new Getdents64Req()),
        ["FListXattrReq"] = b => Run(b, new FListXattrReq()),
        ["EmptyMessage"] = b => Run(b, new EmptyMessage()),
        ["SizedString"] = b => Run(b, new SizedString()),
        ["StringArray"] = b => Run(b, new StringArray()),
        ["FdArray"] = b => Run(b, new FdArray()),
        ["GIDArray"] = b => Run(b, new GIDArray()),
        ["MountResp"] = b => Run(b, new MountResp()),
        ["WalkReq"] = b => Run(b, new WalkReq()),
        ["WalkResp"] = b => Run(b, new WalkResp()),
        ["WalkStatResp"] = b => Run(b, new WalkStatResp()),
        ["OpenCreateAtReq"] = b => Run(b, new OpenCreateAtReq()),
        ["CloseReq"] = b => Run(b, new CloseReq()),
        ["FsyncReq"] = b => Run(b, new FsyncReq()),
        ["PReadResp"] = b => Run(b, new PReadResp { Buf = new byte[64] }),
        ["PWriteReq"] = b => Run(b, new PWriteReq()),
        ["MkdirAtReq"] = b => Run(b, new MkdirAtReq()),
        ["MknodAtReq"] = b => Run(b, new MknodAtReq()),
        ["SymlinkAtReq"] = b => Run(b, new SymlinkAtReq()),
        ["LinkAtReq"] = b => Run(b, new LinkAtReq()),
        ["ReadLinkAtResp"] = b => Run(b, new StringResp()),
        ["ConnectWithGroupsReq"] = b => Run(b, new ConnectWithGroupsReq()),
        ["BindAtReq"] = b => Run(b, new BindAtReq()),
        ["AcceptResp"] = b => Run(b, new StringResp()),
        ["UnlinkAtReq"] = b => Run(b, new UnlinkAtReq()),
        ["RenameAtReq"] = b => Run(b, new RenameAtReq()),
        ["RenameAt2Req"] = b => Run(b, new RenameAt2Req()),
        ["Dirent64"] = b => Run(b, new Dirent64()),
        ["Getdents64Resp"] = b => Run(b, new Getdents64Resp()),
        ["FGetXattrReq"] = b => Run(b, new FGetXattrReq()),
        ["FGetXattrResp"] = b => Run(b, new StringResp()),
        ["FSetXattrReq"] = b => Run(b, new FSetXattrReq()),
        ["FRemoveXattrReq"] = b => Run(b, new FRemoveXattrReq()),
        ["FListXattrResp"] = b => Run(b, new FListXattrResp()),
    };

    [Fact]
    public void CodecsMatchGo()
    {
        var seen = new HashSet<string>();
        foreach (var line in Golden.Lines("lisafs", "messages.txt"))
        {
            var f = line.Split(' ', 3);
            seen.Add(f[0]);
            Assert.True(s_types.TryGetValue(f[0], out var decode), f[0]);
            Assert.Equal(f[0] + " " + f[2], f[0] + " " + decode(Convert.FromHexString(f[1])));
        }
        Assert.Equal(s_types.Count, seen.Count);
    }

    [Fact]
    public void SizedStringTruncatesLikeGo()
    {
        // Go writes the 16-bit truncated length and only that many bytes.
        var s = new SizedString(new byte[65537]);
        Assert.Equal(65539, s.SizeBytes());
        var buf = new byte[65539];
        Assert.Equal(3, s.MarshalBytes(buf));
        Assert.Equal(1, buf[0]);
    }

    [Fact]
    public void FixedEncodingDoesNotAllocate()
    {
        var req = new PReadReq { Offset = 1, FD = 2, Count = 3 };
        var resp = new OpenCreateAtResp();
        var buf = new byte[256];
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                req.MarshalBytes(buf);
                resp.CheckedUnmarshal(buf, out _);
                resp.MarshalUnsafe(buf);
            }
        });
        Assert.Equal(0, bytes);
    }
}
