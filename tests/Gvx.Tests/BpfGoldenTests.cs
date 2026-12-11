using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Bpf;
using BpfPkg = Gvx.Bpf.Bpf;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/bpf (pkg/bpf).</summary>
public sealed class BpfGoldenTests
{
    internal static byte[] Hex(string s) => s == "-" ? [] : Convert.FromHexString(s);

    internal static string Hex(ReadOnlySpan<byte> b) => b.IsEmpty ? "-" : Convert.ToHexStringLower(b);

    internal static Instruction[] Insns(string hex) => MemoryMarshal.Cast<byte, Instruction>(Hex(hex)).ToArray();

    private static string HexOf(ReadOnlySpan<Instruction> insns) => Hex(BpfPkg.ToBytecode(insns));

    private static string Result(bool ok, uint v, Error e) => ok ? v.ToString() : $"E{e.Code}@{e.PC}";

    private static string Exec<TEndian>(Program p, byte[] input) where TEndian : IEndianness =>
        Result(BpfPkg.TryExec<TEndian>(p, input, out uint v, out Error e), v, e);

    private static void Same(string want, string got, string context)
    {
        if (want != got)
        {
            Assert.Fail($"{context}\nwant {want}\n got {got}");
        }
    }

    [Fact]
    public void Programs()
    {
        var inputs = new List<byte[]>();
        string name = "";
        Instruction[] insns = [];
        Program plain = default;
        var decoded = new List<string>();
        int programs = 0, execs = 0;

        void CheckDecode()
        {
            if (decoded.Count == 0)
            {
                return;
            }
            string want = string.Join("\n", decoded) + "\n";
            Same(want, BpfPkg.DecodeProgram(plain), $"{name} decode");
            decoded.Clear();
        }

        foreach (string line in Golden.Lines("bpf", "programs.txt"))
        {
            string[] f = line.Split(' ', 4);
            switch (f[0])
            {
                case "x":
                {
                    string[] g = line.Split(' ', 4);
                    Same(g[3], new Error(int.Parse(g[1]), int.Parse(g[2])).Message, line);
                    break;
                }
                case "in":
                    Assert.Equal(inputs.Count, int.Parse(f[1]));
                    inputs.Add(Hex(f[2]));
                    break;
                case "p":
                    CheckDecode();
                    name = f[1];
                    insns = Insns(f[2]);
                    programs++;
                    break;
                case "c":
                {
                    bool optimize = f[1] == "1";
                    Instruction[] copy = [.. insns];
                    bool ok = BpfPkg.TryCompile(copy, optimize, out Program p, out Error e);
                    Assert.Equal(insns, copy);
                    string got = ok ? (optimize ? $"ok {HexOf(p.Instructions)}" : "ok") : $"err {e.Message}";
                    Same(line[4..], got, name);
                    if (ok && !optimize)
                    {
                        plain = p;
                    }
                    if (ok && optimize)
                    {
                        Same(HexOf(p.Instructions), HexOf(BpfPkg.Optimize(insns)), $"{name} Optimize");
                    }
                    break;
                }
                case "e":
                {
                    byte[] input = inputs[int.Parse(f[1])];
                    Program opt = BpfPkg.Compile(insns, true);
                    string got = $"e {f[1]} {Exec<BigEndian>(plain, input)} {Exec<LittleEndian>(plain, input)} {Exec<NativeEndian>(plain, input)} {Exec<NativeEndian>(opt, input)}";
                    Same(line, got, name);
                    execs++;
                    break;
                }
                case "m":
                {
                    byte[] input = inputs[int.Parse(f[1])];
                    ExecutionMetrics m = BpfPkg.InstrumentedExec<NativeEndian>(plain, input, out Error? e);
                    string res = e is { } err ? $"E{err.Code}@{err.PC}" : m.ReturnValue.ToString();
                    Same(line, $"m {f[1]} {res} {m}", name);
                    break;
                }
                case "d":
                    decoded.Add(line[2..]);
                    break;
                default:
                    Assert.Fail($"unknown line {line}");
                    break;
            }
        }
        CheckDecode();
        Assert.True(programs > 1000, $"only {programs} programs");
        Assert.True(execs > 5000, $"only {execs} execs");
    }

    [Fact]
    public void Instructions()
    {
        int n = 0;
        foreach (string line in Golden.Lines("bpf", "insns.txt"))
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "s":
                {
                    Instruction ins = Insns(f[1])[0];
                    static string Bit(bool b) => b ? "1" : "0";
                    string flags = Bit(ins.IsReturn()) + Bit(ins.IsJump()) + Bit(ins.IsConditionalJump()) +
                        Bit(ins.IsUnconditionalJump()) + Bit(ins.ModifiesRegisterA()) + Bit(ins.ModifiesRegisterX());
                    JumpOffset[] offs = ins.JumpOffsets();
                    string o = offs.Length == 0 ? "-" : string.Join(",", offs.Select(x => $"{(long)x.Type}:{x.Offset}"));
                    Same(line, $"s {f[1]} {flags} {o} {ins}", "instruction");
                    // Decode throws exactly when String reports an invalid instruction.
                    string text = ins.ToString();
                    if (text.StartsWith("[invalid", StringComparison.Ordinal))
                    {
                        var ex = Assert.Throws<FormatException>(() => BpfPkg.Decode(ins));
                        Assert.EndsWith($": {ex.Message}]", text);
                    }
                    else
                    {
                        Assert.Equal(text, BpfPkg.Decode(ins));
                    }
                    break;
                }
                case "q":
                {
                    Instruction a = Insns(f[1])[0], b = Insns(f[2])[0];
                    Same(line, $"q {f[1]} {f[2]} {(a.Equal(b) ? 1 : 0)} {(a.MayChangeLoad(b) ? 1 : 0)}", "pair");
                    break;
                }
                case "D":
                {
                    Instruction[] list = f[1] == "-" ? [] : [.. f[1].Split(',').Select(h => Insns(h)[0])];
                    string got;
                    try
                    {
                        got = "ok " + BpfPkg.DecodeInstructions(list).Replace('\n', '|');
                    }
                    catch (FormatException e)
                    {
                        got = "err " + e.Message;
                    }
                    Same(line, $"D {f[1]} {got}", "decode");
                    break;
                }
            }
            n++;
        }
        Assert.True(n > 4000);
    }

    [Fact]
    public void Builder()
    {
        string[] lines = Golden.Lines("bpf", "builder.txt");
        ProgramBuilder? b = null;
        var recs = new Dictionary<int, Func<ProgramFragment>>();
        int scripts = 0;
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            string got;
            switch (f[0])
            {
                case "b":
                    b = new ProgramBuilder();
                    recs.Clear();
                    scripts++;
                    continue;
                case "s":
                    b!.AddStmt(ushort.Parse(f[1]), uint.Parse(f[2]));
                    got = line;
                    break;
                case "j":
                    b!.AddJump(ushort.Parse(f[1]), uint.Parse(f[2]), byte.Parse(f[3]), byte.Parse(f[4]));
                    got = line;
                    break;
                case "R":
                    for (int i = 0; i < int.Parse(f[1]); i++)
                    {
                        b!.AddStmt(BpfPkg.Ld | BpfPkg.Abs | BpfPkg.W, 4);
                    }
                    got = line;
                    break;
                case "D":
                    b!.AddDirectJumpLabel(f[1]);
                    got = line;
                    break;
                case "T":
                    b!.AddJumpTrueLabel(ushort.Parse(f[1]), uint.Parse(f[2]), f[3], byte.Parse(f[4]));
                    got = line;
                    break;
                case "F":
                    b!.AddJumpFalseLabel(ushort.Parse(f[1]), uint.Parse(f[2]), byte.Parse(f[3]), f[4]);
                    got = line;
                    break;
                case "J":
                    b!.AddJumpLabels(ushort.Parse(f[1]), uint.Parse(f[2]), f[3], f[4]);
                    got = line;
                    break;
                case "l":
                    try
                    {
                        b!.AddLabel(f[1]);
                        got = $"l {f[1]} ok";
                    }
                    catch (ProgramBuilderException e)
                    {
                        got = $"l {f[1]} err {e.Message}";
                    }
                    break;
                case "r":
                    recs[int.Parse(f[1])] = b!.Record();
                    got = line;
                    break;
                case "f":
                {
                    ProgramFragment frag = recs[int.Parse(f[1])]();
                    FragmentOutcomes o = frag.Outcomes();
                    got = $"f {f[1]} {frag}|{o}|{(o.MayReturn() ? 1 : 0)}|{(frag.MayModifyRegisterA() ? 1 : 0)}";
                    break;
                }
                case "i":
                    try
                    {
                        got = $"i ok {HexOf(b!.Instructions())}";
                    }
                    catch (ProgramBuilderException e)
                    {
                        got = $"i err {e.Message}";
                        Assert.NotNull(e.Partial);
                    }
                    break;
                default:
                    Assert.Fail($"unknown line {line}");
                    return;
            }
            Same(line, got, $"script {scripts}");
        }
        Assert.Equal(1000, scripts);
    }

    [Fact]
    public void Bytecode()
    {
        foreach (string line in Golden.Lines("bpf", "bytecode.txt"))
        {
            string[] f = line.Split(' ', 3);
            byte[] input = Hex(f[0]);
            string got;
            try
            {
                got = $"{f[0]} ok {HexOf(BpfPkg.ParseBytecode(input))}";
            }
            catch (FormatException e)
            {
                got = $"{f[0]} err {e.Message}";
            }
            catch (IndexOutOfRangeException)
            {
                got = $"{f[0]} panic";
            }
            Same(line, got, "bytecode");
        }
    }

    [Fact]
    public void InstructionCountLimits()
    {
        Instruction ret = BpfPkg.Stmt(BpfPkg.Ret | BpfPkg.K, 0);
        Assert.False(BpfPkg.TryCompile([], false, out _, out Error e));
        Assert.Equal(new Error(BpfPkg.InvalidInstructionCount, 0), e);
        Assert.True(BpfPkg.TryCompile(Enumerable.Repeat(ret, BpfPkg.MaxInstructions).ToArray(), true, out Program p, out _));
        Assert.Equal(1, p.Length);
        Assert.False(BpfPkg.TryCompile(Enumerable.Repeat(ret, BpfPkg.MaxInstructions + 1).ToArray(), false, out _, out e));
        Assert.Equal("at l4097: invalid number of instructions", e.Message);
        var ex = Assert.Throws<BpfException>(() => BpfPkg.Compile([], false));
        Assert.Equal(e with { PC = 0 }, ex.Error);
    }

    [Fact]
    public void ZeroProgramFallsOffTheEnd()
    {
        Assert.False(BpfPkg.TryExec<NativeEndian>(default, [], out _, out Error e));
        Assert.Equal(new Error(BpfPkg.InvalidEndOfProgram, 0), e);
        Assert.Throws<BpfException>(() => BpfPkg.Exec<NativeEndian>(default, []));
    }

    [Fact]
    public void InstructionConvertsToAbiStruct()
    {
        Instruction ins = BpfPkg.Jump(BpfPkg.Jmp | BpfPkg.Jeq | BpfPkg.K, 0x12345678, 3, 4);
        BPFInstruction raw = ins;
        Assert.Equal(Marshalling.Marshaller.Marshal(raw), BpfPkg.ToBytecode([ins]).ToArray());
        Instruction back = raw;
        Assert.Equal(ins, back);
        Assert.Equal(BpfPkg.RawInstruction(0x15, 3, 4, 0x12345678), back);
    }

    [Fact]
    public void BuilderResolvesLabelsInInsertionOrder()
    {
        // Go picks the failing label in map order; the port uses insertion order.
        var b = new ProgramBuilder();
        b.AddDirectJumpLabel("first");
        b.AddDirectJumpLabel("second");
        var e = Assert.Throws<ProgramBuilderException>(() => b.Instructions());
        Assert.Equal("label target not set: first", e.Message);

        // A second call after a failure sees resolved jumps that are no longer
        // label placeholders, as Go does.
        b = new ProgramBuilder();
        b.AddDirectJumpLabel("ok");
        b.AddDirectJumpLabel("bad");
        b.AddLabel("ok");
        b.AddStmt(BpfPkg.Ret | BpfPkg.K, 0);
        e = Assert.Throws<ProgramBuilderException>(() => b.Instructions());
        Assert.Equal("label target not set: bad", e.Message);
        Assert.Equal(1u, e.Partial![0].K);
        b.AddLabel("bad");
        b.AddStmt(BpfPkg.Ret | BpfPkg.K, 0);
        e = Assert.Throws<ProgramBuilderException>(() => b.Instructions());
        Assert.Equal("jump target is not a label", e.Message);
    }

    [Fact]
    public void MetricsReuseBuffers()
    {
        Program p = BpfPkg.Compile([BpfPkg.Stmt(BpfPkg.Ld | BpfPkg.Abs | BpfPkg.B, 1), BpfPkg.Stmt(BpfPkg.Ret | BpfPkg.A, 0)], false);
        var m = new ExecutionMetrics();
        Assert.Null(BpfPkg.InstrumentedExecWithMetrics<NativeEndian>(p, [1, 2, 3, 4], m));
        Assert.Equal("returned 2, covered 2/2 instructions (all), read input bytes 1 (4 total input bytes)", m.ToString());
        Assert.Equal(new Error(BpfPkg.InvalidLoad, 0), BpfPkg.InstrumentedExecWithMetrics<NativeEndian>(p, [9], m));
        Assert.Equal("returned 0, covered 1/2 instructions (0), read input bytes none (1 total input bytes)", m.ToString());
        long bytes = Alloc.Min(() => BpfPkg.InstrumentedExecWithMetrics<NativeEndian>(p, [1, 2, 3], m));
        Assert.Equal(0, bytes);
    }

    [Fact]
    public void ExecDoesNotAllocate()
    {
        Program p = BpfPkg.Compile(BpfPkg.ParseBytecode(Golden.Bytes("bpf", "bench_filter.bin")), false);
        byte[] inputs = Golden.Bytes("bpf", "bench_inputs.bin");
        SeccompData[] data = MemoryMarshal.Cast<byte, SeccompData>(inputs).ToArray();
        ulong sum = 0;
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < data.Length; i++)
            {
                BpfPkg.TryExec<NativeEndian>(p, inputs.AsSpan(i * 64, 64), out uint v, out _);
                BpfPkg.TryExec<NativeEndian, SeccompData>(p, in data[i], out uint w, out _);
                sum += v + w;
            }
        });
        Assert.Equal(0, bytes);
        Assert.NotEqual(0ul, sum);
    }

    [Fact]
    public void FastPathMatchesPlainInterpreter()
    {
        // Exec runs fused, precompiled code; InstrumentedExec runs the plain
        // loop. Both must agree on results and error PCs for every input length.
        var rng = new Random(5);
        var metrics = new ExecutionMetrics();
        int fusedPairs = 0;
        foreach (string line in Golden.Lines("bpf", "programs.txt"))
        {
            if (!line.StartsWith("p ", StringComparison.Ordinal))
            {
                continue;
            }
            Instruction[] insns = Insns(line.Split(' ')[2]);
            for (int pc = 0; pc + 1 < insns.Length; pc++)
            {
                if (insns[pc].OpCode == (BpfPkg.Ld | BpfPkg.Abs | BpfPkg.W) && insns[pc + 1].IsConditionalJump())
                {
                    fusedPairs++;
                }
            }
            foreach (bool optimize in new[] { false, true })
            {
                if (!BpfPkg.TryCompile(insns, optimize, out Program p, out _))
                {
                    break;
                }
                for (int n = 0; n < 72; n += 1 + rng.Next(6))
                {
                    byte[] input = new byte[n];
                    rng.NextBytes(input);
                    bool ok = BpfPkg.TryExec<BigEndian>(p, input, out uint v, out Error e);
                    Error? want = BpfPkg.InstrumentedExecWithMetrics<BigEndian>(p, input, metrics);
                    Assert.Equal(want is null, ok);
                    if (ok)
                    {
                        Assert.Equal(metrics.ReturnValue, v);
                    }
                    else
                    {
                        Assert.Equal(want, e);
                    }
                }
            }
        }
        Assert.True(fusedPairs > 500, $"only {fusedPairs} fusable pairs");
    }

    [Fact]
    public void JumpIntoFusedPairRunsThePlainCompare()
    {
        // 0: ja 1 -> 2; 1: ld [0]; 2: jeq 7 (fused into 1); 3: ret 1; 4: ret 2.
        Program p = BpfPkg.Compile(
        [
            BpfPkg.Jump(BpfPkg.Jmp | BpfPkg.Ja, 1, 0, 0),
            BpfPkg.Stmt(BpfPkg.Ld | BpfPkg.Abs | BpfPkg.W, 0),
            BpfPkg.Jump(BpfPkg.Jmp | BpfPkg.Jeq | BpfPkg.K, 0, 0, 1),
            BpfPkg.Stmt(BpfPkg.Ret | BpfPkg.K, 1),
            BpfPkg.Stmt(BpfPkg.Ret | BpfPkg.K, 2),
        ], false);
        // A is still 0 at pc 2, so the compare is true even with a short input.
        Assert.Equal(1u, BpfPkg.Exec<NativeEndian>(p, []));
    }

    [Fact]
    public void StructInputMatchesBytes()
    {
        Program p = BpfPkg.Compile(BpfPkg.ParseBytecode(Golden.Bytes("bpf", "bench_raw_filter.bin")), true);
        byte[] inputs = Golden.Bytes("bpf", "bench_inputs.bin");
        for (int i = 0; i < inputs.Length / 64; i++)
        {
            SeccompData d = MemoryMarshal.Read<SeccompData>(inputs.AsSpan(i * 64));
            Assert.True(BpfPkg.TryExec<NativeEndian, SeccompData>(p, in d, out uint a, out _));
            Assert.Equal(BpfPkg.Exec<NativeEndian>(p, inputs.AsSpan(i * 64, 64)), a);
        }
    }
}
