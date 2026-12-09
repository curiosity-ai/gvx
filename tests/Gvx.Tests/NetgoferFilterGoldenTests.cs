// Replays tests/golden/netgoferfilter, produced by
// oracle/golden_netgoferfilter.go: the netgofer seccomp programs of
// runsc/gofer/net/filter and its config package.

using System.Globalization;
using System.Runtime.InteropServices;
using Gvx.Runsc.Gofer.Net.Filter.Config;
using Gvx.Seccomp;
using Gvx.Seccomp.PrecompiledSeccomp;
using GoferFilter = Gvx.Runsc.Gofer.Filter.Filter;
using NetConfig = Gvx.Runsc.Gofer.Net.Filter.Config.Config;
using NetFilter = Gvx.Runsc.Gofer.Net.Filter.Filter;
using NetOptions = Gvx.Runsc.Gofer.Net.Filter.Config.Options;

namespace Gvx.Tests;

public class NetgoferFilterGoldenTests
{
    private static string Words(IEnumerable<uint> ws) => string.Join(",", ws.Select(w => w.ToString("x8", CultureInfo.InvariantCulture)));

    private static string Insns(IReadOnlyList<Gvx.Bpf.Instruction> insns) =>
        $"{insns.Count} {string.Join(",", insns.Select(i => $"{i.OpCode:x4}:{i.JumpIfTrue:x2}:{i.JumpIfFalse:x2}:{i.K:x8}"))}";

    /// <summary>The netgofer seccomp programs match Go's byte for byte.</summary>
    [Fact]
    public void Filters()
    {
        Assert.SkipUnless(RuntimeInformation.ProcessArchitecture == Architecture.X64, "golden data is linux/amd64");
        var o = new List<string>();
        for (Mode m = 0; m <= Mode.Passt + 1; m++)
        {
            o.Add($"mode {(long)m} {m.String()}");
        }
        foreach (var opt in new NetOptions[]
        {
            default,
            new() { Mode = Mode.Proxy, ProfileEnabled = true },
            new() { Mode = Mode.Passt, CgoEnabled = true, ProfileEnabled = true },
            new() { Mode = Mode.Proxy, ExtraRules = [new SyscallRules()] },
        })
        {
            string[] ws = opt.Warnings();
            string warnings = ws.Length > 0 ? string.Join("|", ws).Replace(' ', '_') : "-";
            o.Add($"key {opt.ConfigKey().Replace(' ', ',')} {warnings}");
        }
        foreach (var p in NetConfig.PrecompiledPrograms())
        {
            string name = p.Name.Replace(' ', ',');
            o.Add($"pre {name} {string.Join(",", p.VarOffsets.Keys.Order(StringComparer.Ordinal))} {Words(p.Bytecode32)}");
            var vars = new Values();
            vars.SetUint64(GoferFilter.SelfPIDVarName, 4242);
            o.Add($"render {name} {Insns(p.RenderInstructions(vars))}");
        }
        foreach (Mode m in new[] { (Mode)0, Mode.Passt + 1 })
        {
            var e = Assert.Throws<InvalidOperationException>(() => new NetOptions { Mode = m }.Rules());
            o.Add($"panic {(long)m} {e.Message}");
        }
        o.Add($"precompiled {NetFilter.ListPrecompiled().Length} {(NetFilter.PrecompilationDisabledAtBuildTime ? "true" : "false")}");
        Assert.Equal(Golden.Lines("netgoferfilter", "filters.txt"), o);
    }
}
