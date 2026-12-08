using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Gvx.Abi;
using Gvx.Bpf;
using Gvx.Seccomp;
using Gvx.Seccomp.PrecompiledSeccomp;
using static Gvx.Tests.BpfGoldenTests;
using BpfPkg = Gvx.Bpf.Bpf;
using PcsPkg = Gvx.Seccomp.PrecompiledSeccomp.PrecompiledSeccomp;
using SeccompPkg = Gvx.Seccomp.Seccomp;
using SeccompProgram = Gvx.Seccomp.Program;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/seccomp (pkg/seccomp and precompiledseccomp).</summary>
public sealed class SeccompGoldenTests
{
    private static void Same(string want, string got, string context)
    {
        if (want != got)
        {
            Assert.Fail($"{context}\nwant {want}\n got {got}");
        }
    }

    private static string Repr(ISyscallRule r)
    {
        var sb = new StringBuilder();
        r.Repr(sb);
        return sb.ToString();
    }

    private static byte[] DataBytes(SeccompData d) => Marshalling.Marshaller.Marshal(d);

    private static int CompareBytes(byte[] a, byte[] b) => a.AsSpan().SequenceCompareTo(b);

    [Fact]
    public void Matchers()
    {
        int n = 0;
        foreach (string line in Golden.Lines("seccomp", "matchers.txt"))
        {
            string[] f = line[2..].Split('|');
            IValueMatcher vm = ((PerArg)SeccompText.ParseRule($"P({f[0]},_,_,_,_,_,_)"))[0]!;
            var sb = new StringBuilder();
            vm.Repr(sb);
            string iv = string.Join(",", vm.InterestingValues().Select(v => v.ToString("x", CultureInfo.InvariantCulture)));
            Same(line, $"m {f[0]}|{vm}|{sb}|{iv}", "matcher");
            n++;
        }
        Assert.True(n > 400);
    }

    [Fact]
    public void Rules()
    {
        string[] lines = Golden.Lines("seccomp", "rules.txt");
        var cache = new OptimizedRuleCache();
        int index = -1;
        for (int i = 0; i < lines.Length; i++)
        {
            Assert.StartsWith("r ", lines[i]);
            string text = lines[i][2..];
            index++;
            ISyscallRule rule = SeccompText.ParseRule(text);
            Same(lines[i + 1], "s " + rule, text);
            Same(lines[i + 2], "p " + Repr(rule), text);
            OptimizedRuleCache? c = index % 2 == 1 ? cache : null;
            ISyscallRule opt = SeccompPkg.OptimizeSyscalls(rule, c);
            Same(lines[i + 3], "o " + opt, text);
            Same(lines[i + 4], "q " + Repr(opt), text);
            i += 4;
            if (i + 1 < lines.Length && lines[i + 1].StartsWith("q ", StringComparison.Ordinal))
            {
                ISyscallRule again = SeccompPkg.OptimizeSyscalls(SeccompText.ParseRule(text), c);
                Same(lines[i + 1], "q " + Repr(again), text + " (again)");
                i++;
            }
        }
        Assert.True(index > 700);
    }

    [Fact]
    public void Builds()
    {
        string[] lines = Golden.Lines("seccomp", "builds.txt");
        var cache = new OptimizedRuleCache();
        int cases = 0, built = 0, execs = 0;
        int at = 0;
        while (at < lines.Length)
        {
            Assert.StartsWith("case ", lines[at]);
            string name = lines[at++];
            cases++;
            string opt = lines[at++][4..];
            var sets = new List<RuleSet>();
            while (lines[at].StartsWith("rs ", StringComparison.Ordinal))
            {
                sets.Add(SeccompText.ParseRuleSet(lines[at++][3..]));
            }
            var inputSets = new List<RuleSet>();
            foreach (RuleSet rs in sets)
            {
                Same(lines[at++], "str " + rs.Rules.ToString().Replace('\n', '|'), name);
                string tc = lines[at++];
                if (tc == "tc skip")
                {
                    continue;
                }
                inputSets.Add(rs);
                List<byte[]> cases1 = [.. rs.Rules.UsefulTestCases(SeccompText.GoldenAuditArch).Select(DataBytes)];
                cases1.Sort(CompareBytes);
                byte[] hash = SHA256.HashData(cases1.SelectMany(b => b).ToArray());
                Same(tc, $"tc {cases1.Count} {Convert.ToHexStringLower(hash)}", name);
            }
            // Inputs come from the rules before Build, which may rewrite them.
            List<byte[]> inputs = TestInputs(inputSets, 150);
            var prog = new SeccompProgram { RuleSets = sets, Options = SeccompText.ParseOptions(opt, cache) };
            string result = lines[at++];
            Instruction[] insns;
            try
            {
                insns = prog.Build(out BuildStats stats);
                Same(result, $"ok {HexOf(insns)} {stats.SizeBeforeOptimizations} {stats.SizeAfterOptimizations}", name);
            }
            catch (SeccompException e)
            {
                Same(result, "err " + e.Message, name);
                continue;
            }
            catch (InvalidOperationException e)
            {
                Same(result, "panic " + e.Message, name);
                continue;
            }
            built++;
            while (lines[at].StartsWith("in ", StringComparison.Ordinal))
            {
                inputs.Add(Hex(lines[at++][3..]));
            }
            Gvx.Bpf.Program p = BpfPkg.Compile(insns, false);
            string res = string.Join(",", inputs.Select(input =>
                BpfPkg.TryExec<NativeEndian>(p, input, out uint v, out Error e) ? v.ToString(CultureInfo.InvariantCulture) : $"E{e.Code}@{e.PC}"));
            execs += inputs.Count;
            Same(lines[at++], "res " + res, name);
            Instruction[] again = prog.Build(out _);
            string againText = HexOf(again) == HexOf(insns) ? "same" : HexOf(again);
            Same(lines[at++], "again " + againText, name);
        }
        Assert.Equal(226, cases);
        Assert.True(built > 200, $"only {built} builds");
        Assert.True(execs > 10000, $"only {execs} execs");
    }

    private static string HexOf(ReadOnlySpan<Instruction> insns) => Hex(BpfPkg.ToBytecode(insns));

    /// <summary>Mirrors scTestInputs: sorted, deduplicated test cases thinned to limit.</summary>
    private static List<byte[]> TestInputs(List<RuleSet> sets, int limit)
    {
        var seen = new HashSet<string>();
        var all = new List<byte[]>();
        foreach (RuleSet rs in sets)
        {
            foreach (SeccompData d in rs.Rules.UsefulTestCases(SeccompText.GoldenAuditArch))
            {
                byte[] b = DataBytes(d);
                if (seen.Add(Convert.ToHexString(b)))
                {
                    all.Add(b);
                }
            }
        }
        all.Sort(CompareBytes);
        if (all.Count <= limit)
        {
            return all;
        }
        var outList = new List<byte[]>(limit);
        for (int i = 0; i < limit; i++)
        {
            outList.Add(all[(int)((long)i * all.Count / limit)]);
        }
        return outList;
    }

    [Fact]
    public void Actions()
    {
        foreach (string line in Golden.Lines("seccomp", "actions.txt"))
        {
            string s = line[2..].Split('|')[0];
            SeccompAction a = SeccompText.ParseAction(s);
            string bpf;
            try
            {
                bpf = a.BPF(new BPFAction(Linux.SECCOMP_RET_ERRNO | 0x26)).Value.ToString(CultureInfo.InvariantCulture);
            }
            catch (InvalidOperationException e)
            {
                bpf = "panic " + e.Message;
            }
            Same(line, $"a {s}|{a}|{bpf}|{a.Code(0x2a)}", "action");
        }
    }

    [Fact]
    public void ForSingleArgument()
    {
        foreach (string line in Golden.Lines("seccomp", "single.txt"))
        {
            string[] head = line.Split(' ', 4);
            ulong sysno = ulong.Parse(head[1], CultureInfo.InvariantCulture);
            int arg = int.Parse(head[2], CultureInfo.InvariantCulture);
            string text = head[3].Split('|')[0];
            SyscallRules sr = new SyscallRules().Add(5, SeccompText.ParseRule(text));
            var seen = new List<string>();
            string err = "-";
            try
            {
                sr.ForSingleArgument(sysno, arg, vm =>
                {
                    seen.Add(vm?.ToString() ?? "<nil>");
                    return vm is NotEqual ? "no NotEqual" : null;
                });
            }
            catch (SeccompException e)
            {
                err = e.Message;
            }
            Same(line, $"f {sysno} {arg} {text}|{string.Join(";", seen)}|{err}", "single");
        }
    }

    /// <summary>The templates of scPrecompiledTemplates in oracle/golden_seccomp.go.</summary>
    private static readonly (string Name, string[] Vars, string Opt, string[] Lines)[] s_templates =
    [
        ("plain", [], "kill_process - 0 - 0", ["allow 0 1=A 2=P(eq5,_,_,_,_,_,_)"]),
        ("fd", ["fd"], "kill_process - 0 - 0", ["allow 0 0=P(eq{fd},_,_,_,_,_,_) 1=P(eq{fd},*,_,_,_,_,_) 3=A"]),
        ("two", ["b", "a"], "return_error:0001 kill_thread 0 - 0", ["allow 0 7=O(P(eq{a},_,_,_,_,_,_),P(eq{b},_,_,_,_,_,_)) 9=P(*,eq{b},_,_,_,_,_)"]),
        ("addr64", ["addr_high32bits", "addr_low32bits"], "kill_process - 0 - 0", ["allow 0 9=P(eq[addr],_,_,_,_,_,_) 11=A"]),
        ("optimized_away", ["x"], "kill_process - 0 - 0", ["allow 0 4=O(A,P(eq{x},_,_,_,_,_,_))"]),
        ("unused", ["x"], "kill_process - 0 - 0", ["allow 0 4=A"]),
        ("dupe", ["x", "x"], "kill_process - 0 - 0", ["allow 0 4=A"]),
        ("sysvars", ["sysno_foo", "sysno_bar", "flag"], "kill_process - 0 - 0", ["allow 0 {sysno_bar}=A {sysno_foo}=P(eq{flag},_,_,_,_,_,_) 3=A 60=A"]),
        ("sysvar_conflict", ["sysno_foo"], "kill_process - 0 - 0", ["allow 0 {sysno_foo}=A 600=A"]),
    ];

    private static string ValuesText(Values v) =>
        v.Count == 0 ? "-" : string.Join(",", v.Keys.Order(StringComparer.Ordinal).Select(k => $"{k}={v[k]}"));

    [Fact]
    public void Precompiled()
    {
        string[] lines = Golden.Lines("seccomp", "precompiled.txt");
        int at = 0;
        foreach ((string name, string[] vars, string opt, string[] rsLines) in s_templates)
        {
            Same(lines[at++], "t " + name, name);
            Gvx.Seccomp.PrecompiledSeccomp.Program p;
            try
            {
                p = PcsPkg.Precompile(name, vars, vals => new SeccompProgram
                {
                    RuleSets = [.. rsLines.Select(l => SeccompText.ParseRuleSet(l, vals))],
                    Options = SeccompText.ParseOptions(opt, null),
                });
            }
            catch (SeccompException e)
            {
                Same(lines[at++], "pre err " + e.Message, name);
                continue;
            }
            Same(lines[at++], "pre ok " + Convert.ToHexStringLower(Encoding.UTF8.GetBytes(p.Expr("\t", "precompiledseccomp"))), name);
            Same(lines[at++], "case " + Convert.ToHexStringLower(Encoding.UTF8.GetBytes(p.SwitchCase("pcs"))), name);

            var sets = new List<Values>();
            var baseVals = new Values();
            for (int i = 0; i < vars.Length; i++)
            {
                baseVals[vars[i]] = vars[i].StartsWith("sysno_", StringComparison.Ordinal) ? (uint)(500 + (10 * i)) : (uint)(7 + (3 * i));
            }
            sets.Add(baseVals);
            Values bad = baseVals.Copy();
            bad["extra"] = 1;
            sets.Add(bad);
            if (vars.Length > 0)
            {
                Values missing = baseVals.Copy();
                missing.Remove(vars[0]);
                missing["other"] = 3;
                sets.Add(missing);
            }
            if (vars.Any(v => v.StartsWith("sysno_", StringComparison.Ordinal)))
            {
                string v = vars.First(v => v.StartsWith("sysno_", StringComparison.Ordinal));
                Values low = baseVals.Copy();
                low[v] = 499;
                sets.Add(low);
                Values swap = baseVals.Copy();
                swap["sysno_bar"] = baseVals.Get("sysno_foo");
                swap["sysno_foo"] = baseVals.Get("sysno_bar");
                sets.Add(swap);
            }
            foreach (Values v in sets)
            {
                string got;
                try
                {
                    got = $"render {ValuesText(v)} ok {HexOf(p.RenderInstructions(v.Copy()))}";
                }
                catch (SeccompException e)
                {
                    got = $"render {ValuesText(v)} err {e.Message}";
                }
                Same(lines[at++], got, name);
            }
        }
        Assert.Equal(lines.Length, at);
    }

    [Fact]
    public void BenchFilterMatchesGo()
    {
        SeccompProgram prog = BenchProgram();
        Instruction[] insns = prog.Build(out _);
        Assert.Equal(Golden.Bytes("seccomp", "bench_filter.bin"), BpfPkg.ToBytecode(insns).ToArray());
    }

    /// <summary>Builds the benchmark filter from tests/golden/seccomp/bench_rules.txt.</summary>
    internal static SeccompProgram BenchProgram()
    {
        string[] lines = Golden.Lines("seccomp", "bench_rules.txt");
        return new SeccompProgram
        {
            Options = SeccompText.ParseOptions(lines[0][4..], null),
            RuleSets = [.. lines.Skip(1).Select(l => SeccompText.ParseRuleSet(l[3..]))],
        };
    }

    [Fact]
    public void RuleSetEditing()
    {
        var sr = new SyscallRules();
        sr.Set(1, new MatchAll());
        var e = Assert.Throws<InvalidOperationException>(() => sr.Set(1, new PerArg(new EqualTo(1))));
        Assert.Equal("tried to set syscall rule for sysno=1 to arg[0] == 0x1 but it is already set to true", e.Message);
        sr.Add(1, new PerArg(new EqualTo(2)));
        Assert.Equal("syscall 1: (true || arg[0] == 0x2)", sr.ToString());
        SyscallRules copy = sr.Copy().Merge(new SyscallRules().Add(2, new MatchAll()));
        Assert.Equal([1ul, 2ul], copy.Sysnos());
        Assert.Equal(1, sr.Size());
        sr.Remove(1);
        e = Assert.Throws<InvalidOperationException>(() => sr.Remove(1));
        Assert.Equal("tried to remove syscall rule for sysno=1 but it is not set", e.Message);
        Assert.Equal("(no rules)", sr.ToString());
        Assert.Equal("Or expression cannot be empty", Assert.Throws<InvalidOperationException>(() =>
            new SeccompProgram { RuleSets = [new RuleSet { Rules = new SyscallRules().Add(1, new Or()), Action = SeccompAction.Allow }], Options = new() { SkipOptimizations = true } }.Build(out _)).Message);
    }

    [Fact]
    public void DenyNewExecMappingsAndInput()
    {
        Assert.Equal(Arch.IsArm64
            ? "syscall 222: arg[2] & 0x4 == 0x4\nsyscall 226: arg[2] & 0x4 == 0x4"
            : "syscall 9: arg[2] & 0x4 == 0x4\nsyscall 10: arg[2] & 0x4 == 0x4", SeccompPkg.DenyNewExecMappings.ToString());
        var d = new SeccompData { Nr = 3, Arch = SeccompPkg.LinuxAuditArch };
        Span<byte> buf = stackalloc byte[80];
        Assert.Equal(64, SeccompPkg.DataAsBPFInput(in d, buf).Length);
        Assert.Equal(3, MemoryMarshal.Read<int>(buf));
        Assert.Throws<InvalidOperationException>(() => SeccompPkg.DataAsBPFInput(in d, new byte[8]));
    }

    [Fact]
    public void ValuesHelpers()
    {
        var v = new Values();
        v.SetUint64("a", 0x1_0000_0002);
        Assert.Equal(0x1_0000_0002ul, v.GetUint64("a"));
        Assert.Equal("a", v.Uint64VarName("a_low32bits"));
        Assert.Equal("", v.Uint64VarName("a"));
        Assert.Equal(0x1_0000_0002ul, v.PopUint64("a"));
        Assert.Empty(v);
        v.SetSyscall("foo", 501);
        Assert.Equal(501ul, v.PopSyscall("foo"));
        var sn = PcsPkg.PrecompileSyscallNumbers("b", "a");
        Assert.Equal(500ul, sn["a"]);
        Assert.Equal(501ul, sn["b"]);
        Assert.Equal("a,b", PcsPkg.Key(sn));
        var syscalls = new[] { new VarSyscall { Name = "a", HostSysno = () => (600, true), Rule = new MatchAll() }, new VarSyscall { Name = "b" } };
        Assert.Equal(["a"], PcsPkg.HostSupportedVariableSyscallNumbers(syscalls).Keys);
        var vars = new Values();
        PcsPkg.SetVars(sn, vars);
        Assert.Equal("syscall 500: true", PcsPkg.VarSyscallRules(syscalls, PcsPkg.HostSupportedVariableSyscallNumbers(syscalls), vars).ToString());
    }
}
