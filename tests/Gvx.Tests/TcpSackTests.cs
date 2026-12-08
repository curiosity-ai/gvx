// Differential tests for the SACK logic of pkg/tcpip/transport/tcp,
// replaying tests/golden/tcpsack/sack.txt from oracle/golden_tcpsack.go.

using Gvx.Tcpip.Header;
using Gvx.Tcpip.Seqnum;
using Gvx.Tcpip.Transport.Tcp;
using static Gvx.Tests.TcpipGolden;

namespace Gvx.Tests;

public class TcpSackTests
{
    private static Value V(string s) => new((uint)U(s));

    private static string Blocks(in SACKInfo s)
    {
        var b = new List<string>();
        for (int i = 0; i < s.NumBlocks; i++)
        {
            b.Add($"{s.Blocks[i].Start}-{s.Blocks[i].End}");
        }
        return b.Count == 0 ? "-" : string.Join(",", b);
    }

    private static string State(SACKScoreboard s)
    {
        (SACKBlock[]? blocks, Value max) = s.Copy();
        string b = blocks is null ? "-" : string.Join(",", blocks.Select(x => $"{x.Start}-{x.End}"));
        return $"{b} {max} {s.Sacked()} {B(s.Empty())} \"{s.ToString().Replace("\n", "\\n", StringComparison.Ordinal)}\"";
    }

    [Fact]
    public void Golden()
    {
        SACKInfo info = default;
        SACKScoreboard sb = null!;
        Replay("tcpsack", "sack.txt", 20000, new()
        {
            ["sinfo"] = _ =>
            {
                info = default;
                return "ok";
            },
            ["supd"] = f =>
            {
                Tcp.UpdateSACKBlocks(ref info, V(f[1]), V(f[2]), V(f[3]));
                return Blocks(info);
            },
            ["strim"] = f =>
            {
                Tcp.TrimSACKBlockList(ref info, V(f[1]));
                return Blocks(info);
            },
            ["sbnew"] = f =>
            {
                sb = SACKScoreboard.NewSACKScoreboard((ushort)U(f[1]), V(f[2]));
                return State(sb);
            },
            ["sbins"] = f =>
            {
                sb.Insert(new SACKBlock(V(f[1]), V(f[2])));
                return State(sb);
            },
            ["sbdel"] = f =>
            {
                sb.Delete(V(f[1]));
                return State(sb);
            },
            ["sbq"] = f =>
            {
                var r = new SACKBlock(V(f[1]), V(f[2]));
                return $"{B(sb.IsSACKED(r))} {B(sb.IsRangeLost(r))} {B(sb.IsLost(V(f[1])))}";
            },
            ["sbreset"] = _ =>
            {
                sb.Reset();
                return State(sb);
            },
            ["sbstate"] = _ => $"{State(sb)} {sb.SMSS()}",
        });
    }
}
