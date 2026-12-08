// Replays tests/golden/procfs, produced by oracle/golden_procfs.go.

using System.Text;
using Gvx.Runsc.Boot.Procfs;
using Gvx.Sentry.Limits;
using LimitsPkg = Gvx.Sentry.Limits.Limits;

namespace Gvx.Tests;

public sealed class ProcfsGoldenTests
{
    private static ByteString S(string s) => ByteString.FromString(s);

    /// <summary>The same dumps as procfsDump in the oracle.</summary>
    private static ProcessProcfsDump Dump(int i) => i switch
    {
        0 => new(),
        1 => new()
        {
            Exe = S("/bin/sh"),
            Args = [S("sh"), S("-c"), S("echo <a&b> \"q\"\n")],
            Env = [S("A=1"), new ByteString([0xff, 0x00, 0xe2, 0x80, 0xa8, 0xc3, 0xa9])],
            CWD = S("/"),
            FDs = [new(0, S("/dev/null"), 8630), new(3, default, 1)],
            StartTime = 1700000000123456789,
            Root = S("/"),
            Limits = new()
            {
                ["RLIMIT_NOFILE"] = new(1024, 4096),
                ["RLIMIT_AS"] = new(0, LimitsPkg.Infinity),
                ["Z"] = default,
            },
            Cgroup = [new(0, default, S("/")), new(2, S("cpu,memory"), S("/x"))],
            Status = new(S("sh"), 1, 0, new(1, 2, 3, 4), default, 4096, 1),
            Stat = new(1, 1),
            Maps =
            [
                new(new AddrRange(0x400000, 0x401000), AccessType.ReadExecute, S("p"), 0, 8, 1, 1234, S("/bin/sh")),
                new(new AddrRange(0x7fff0000, 0x80000000), AccessType.ReadWrite, default, 9, 0, 0, 0, default),
            ],
        },
        2 => new() { Args = [], Limits = [], Status = new(default, -1, 0, default, default, 0, 0) },
        _ => new()
        {
            Exe = S("x"),
            StartTime = -5,
            Stat = new(-2, 3),
            Maps = [new(default, AccessType.NoAccess, default, 0, 0, 0, 0, default)],
        },
    };

    [Fact]
    public void JsonMatchesGo()
    {
        string[] lines = Golden.Lines("procfs", "dumps.txt");
        Assert.Equal(4, lines.Length);
        for (int i = 0; i < lines.Length; i++)
        {
            Assert.Equal(Encoding.UTF8.GetString(Convert.FromHexString(lines[i])), Dump(i).ToJson());
        }
    }
}
