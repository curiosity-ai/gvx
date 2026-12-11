// Replays tests/golden/ebpf, produced by oracle/golden_ebpf.go.

using System.Globalization;
using Gvx.Abi;
using Gvx.Ebpf;
using EbpfPkg = Gvx.Ebpf.Ebpf;

namespace Gvx.Tests;

public sealed class EbpfGoldenTests
{
    [Fact]
    public void MatchesGo()
    {
        int n = 0;
        foreach (string line in Golden.Lines("ebpf", "ebpf.txt"))
        {
            string[] f = line.Split(' ');
            ulong U(int i) => ulong.Parse(f[i], CultureInfo.InvariantCulture);
            switch (f[0])
            {
                case "max":
                    Assert.Equal(CgroupAttachType.MAX_CGROUP_BPF_ATTACH_TYPE, U(1));
                    break;
                case "parse":
                    IAttachType? at = EbpfPkg.ParseAttachmentType(U(1));
                    if (f[2] == "nil")
                    {
                        Assert.Null(at);
                    }
                    else
                    {
                        Assert.Equal(U(2), ((CgroupAttachType)at!).Value);
                        Assert.Equal(U(3), at.MatchingProgType().Value);
                    }
                    break;
                case "match":
                    Assert.Equal(U(2), new CgroupAttachType(U(1)).MatchingProgType().Value);
                    break;
                case "validate":
                    Program p = EbpfPkg.NewUnverifiedProgram(new EBPFInstruction[2]).Validate(new BPFID(7), Linux.BPF_PROG_TYPE_CGROUP_SKB);
                    Assert.Equal($"validate {p.ID().Value} {p.ProgType().Value} <nil>", line);
                    Assert.Equal(2, p.Instructions.Length);
                    break;
                default:
                    throw new InvalidOperationException(line);
            }
            n++;
        }
        Assert.Equal(98, n);
    }
}
