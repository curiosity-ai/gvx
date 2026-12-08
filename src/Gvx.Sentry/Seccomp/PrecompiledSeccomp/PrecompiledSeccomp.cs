// Port of pkg/seccomp/precompiledseccomp/precompiledseccomp.go and syscalls.go.

using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Gvx.Bpf;
using BpfPkg = Gvx.Bpf.Bpf;

namespace Gvx.Seccomp.PrecompiledSeccomp;

/// <summary>Assigns uint32 values to variable names (Go: precompiledseccomp.Values).</summary>
public sealed class Values : Dictionary<string, uint>
{
    private const string Uint64SuffixHigh = "_high32bits";
    private const string Uint64SuffixLow = "_low32bits";

    public Values()
        : base(StringComparer.Ordinal)
    {
    }

    public Values(IDictionary<string, uint> other)
        : base(other, StringComparer.Ordinal)
    {
    }

    /// <summary>Returns the value of name, or 0 if unset, as a Go map read does.</summary>
    public uint Get(string name) => TryGetValue(name, out uint v) ? v : 0;

    /// <summary>Stores a 64-bit variable as two 32-bit variables.</summary>
    public void SetUint64(string name, ulong value)
    {
        this[name + Uint64SuffixHigh] = (uint)(value >> 32);
        this[name + Uint64SuffixLow] = (uint)value;
    }

    /// <summary>Reads a 64-bit variable stored with <see cref="SetUint64"/>.</summary>
    public ulong GetUint64(string name) => ((ulong)Get(name + Uint64SuffixHigh) << 32) | Get(name + Uint64SuffixLow);

    /// <summary>Reads a 64-bit variable and removes it.</summary>
    public ulong PopUint64(string name)
    {
        ulong v = GetUint64(name);
        Remove(name + Uint64SuffixHigh);
        Remove(name + Uint64SuffixLow);
        return v;
    }

    /// <summary>
    /// Returns the 64-bit variable name of a suffixed 32-bit name, or "" if
    /// varName is not suffixed or both halves are not set.
    /// </summary>
    public string Uint64VarName(string varName)
    {
        if (varName.EndsWith(Uint64SuffixHigh, StringComparison.Ordinal))
        {
            varName = varName[..^Uint64SuffixHigh.Length];
        }
        else if (varName.EndsWith(Uint64SuffixLow, StringComparison.Ordinal))
        {
            varName = varName[..^Uint64SuffixLow.Length];
        }
        else
        {
            return "";
        }
        return ContainsKey(varName + Uint64SuffixHigh) && ContainsKey(varName + Uint64SuffixLow) ? varName : "";
    }

    /// <summary>Returns a copy.</summary>
    public Values Copy() => new(this);

    /// <summary>Sets the syscall number variable of the named syscall.</summary>
    public void SetSyscall(string name, ulong sysno) => this[PrecompiledSeccomp.SyscallVarName(name)] = (uint)sysno;

    /// <summary>Reads the syscall number variable of the named syscall.</summary>
    public ulong GetSyscall(string name) => Get(PrecompiledSeccomp.SyscallVarName(name));

    /// <summary>Reads the syscall number variable of the named syscall and removes it.</summary>
    public ulong PopSyscall(string name)
    {
        ulong sysno = GetSyscall(name);
        Remove(PrecompiledSeccomp.SyscallVarName(name));
        return sysno;
    }

    /// <summary>Formats the values as Go's %v prints a map: sorted keys.</summary>
    public override string ToString() =>
        "map[" + string.Join(' ', Keys.Order(StringComparer.Ordinal).Select(k => $"{k}:{this[k]}")) + "]";

    /// <summary>Returns the error text if syscall number variables cannot be rendered, or null.</summary>
    internal string? CheckSyscallVarsRenderable()
    {
        string[] names = [.. Keys.Where(PrecompiledSeccomp.IsSyscallVarName).Order(StringComparer.Ordinal)];
        for (int i = 0; i < names.Length; i++)
        {
            uint v = this[names[i]];
            if (v < PrecompiledSeccomp.MinSyscallVarValue || v >= PrecompiledSeccomp.MaxSyscallVarValue)
            {
                return $"{PrecompiledSeccomp.ErrSyscallVarsNotRenderable}: variable {GoText.Quote(names[i])} has value {v}, which is not within [{PrecompiledSeccomp.MinSyscallVarValue}, {PrecompiledSeccomp.MaxSyscallVarValue})";
            }
            if (i > 0 && v <= this[names[i - 1]])
            {
                return $"{PrecompiledSeccomp.ErrSyscallVarsNotRenderable}: variable {GoText.Quote(names[i])} has value {v}, which is not greater than the value {this[names[i - 1]]} of variable {GoText.Quote(names[i - 1])}";
            }
        }
        return null;
    }
}

/// <summary>
/// A precompiled seccomp-bpf program with variable slots (Go:
/// precompiledseccomp.Program). Like Go, RenderInstructions writes the
/// variables into <see cref="Bytecode32"/> in place.
/// </summary>
public sealed class Program
{
    /// <summary>The program's name within a set of embedded programs.</summary>
    public string Name { get; init; } = "";

    /// <summary>The raw BPF bytecode as host-order uint32 words.</summary>
    public uint[] Bytecode32 { get; init; } = [];

    /// <summary>The uint32 offsets in Bytecode32 where each variable appears; null if optimized away.</summary>
    public Dictionary<string, int[]?> VarOffsets { get; init; } = new(StringComparer.Ordinal);

    /// <summary>Renders a Go expression for this program, as Go's Expr does.</summary>
    public string Expr(string indentPrefix, string pkgName)
    {
        var sb = new StringBuilder();
        sb.Append(pkgName).Append(".Program{\n");
        sb.Append(indentPrefix).Append("\tName: ").Append(GoText.Quote(Name)).Append(",\n");
        sb.Append(indentPrefix).Append("\tBytecode32: []uint32{\n");
        foreach (uint v in Bytecode32)
        {
            sb.Append(indentPrefix).Append("\t\t0x").Append(v.ToString("x8", CultureInfo.InvariantCulture)).Append(",\n");
        }
        sb.Append(indentPrefix).Append("\t},\n");
        sb.Append(indentPrefix).Append("\tVarOffsets: map[string][]int{\n");
        foreach (string name in VarOffsets.Keys.Order(StringComparer.Ordinal))
        {
            int[]? offsets = VarOffsets[name];
            if (offsets is null || offsets.Length == 0)
            {
                sb.Append(indentPrefix).Append("\t\t").Append(GoText.Quote(name)).Append(": nil,\n");
                continue;
            }
            sb.Append(indentPrefix).Append("\t\t").Append(GoText.Quote(name)).Append(": []int{\n");
            foreach (int o in offsets)
            {
                sb.Append(indentPrefix).Append("\t\t\t").Append(o).Append(",\n");
            }
            sb.Append(indentPrefix).Append("\t\t},\n");
        }
        sb.Append(indentPrefix).Append("\t},\n");
        sb.Append(indentPrefix).Append('}');
        return sb.ToString();
    }

    /// <summary>Renders a Go switch case returning this program.</summary>
    public string SwitchCase(string pkgName) =>
        $"\tcase {GoText.Quote(Name)}:\n\t\treturn {Expr("\t\t\t", pkgName)}, true\n";

    /// <summary>
    /// Writes values into the variable slots and returns the instructions.
    /// values must name exactly the precompiled variables. Throws
    /// <see cref="SeccompException"/> with Go's message otherwise.
    /// </summary>
    public Instruction[] RenderInstructions(Values values)
    {
        if (values.Count != VarOffsets.Count)
        {
            throw new SeccompException($"called with inconsistent vars: got {values} expected {OffsetsText()}");
        }
        if (values.CheckSyscallVarsRenderable() is { } err)
        {
            throw new SeccompException(err);
        }
        foreach ((string name, uint value) in values)
        {
            if (!VarOffsets.TryGetValue(name, out int[]? offsets))
            {
                throw new SeccompException($"var {GoText.Quote(name)} was not defined in precompiled instructions (defined: {OffsetsText()})");
            }
            foreach (int o in offsets ?? [])
            {
                Bytecode32[o] = value;
            }
        }
        return PrecompiledSeccomp.Uint32SliceToInstructions(Bytecode32);
    }

    /// <summary>Formats VarOffsets as Go's %v prints the map.</summary>
    private string OffsetsText() =>
        "map[" + string.Join(' ', VarOffsets.Keys.Order(StringComparer.Ordinal).Select(k => $"{k}:[{string.Join(' ', VarOffsets[k] ?? [])}]")) + "]";
}

/// <summary>A syscall whose number is only known at runtime (Go: precompiledseccomp.VarSyscall).</summary>
public sealed class VarSyscall
{
    /// <summary>The syscall name. Names must sort in the same order as the numbers.</summary>
    public string Name { get; init; } = "";

    /// <summary>Returns the host syscall number and whether the host may use it.</summary>
    public Func<(ulong Sysno, bool Ok)> HostSysno { get; init; } = () => (0, false);

    /// <summary>The rule for the syscall.</summary>
    public ISyscallRule Rule { get; init; } = new MatchAll();
}

/// <summary>Package-level functions of precompiledseccomp.</summary>
public static class PrecompiledSeccomp
{
    /// <summary>The smallest value of a syscall number variable when rendering.</summary>
    public const uint MinSyscallVarValue = 500;

    /// <summary>The exclusive largest value of a syscall number variable when rendering.</summary>
    public const uint MaxSyscallVarValue = 0x80000000;

    private const string SyscallVarPrefix = "sysno_";

    /// <summary>The text of Go's ErrSyscallVarsNotRenderable.</summary>
    public const string ErrSyscallVarsNotRenderable = "syscall number variables cannot be rendered into precompiled program";

    private const int MaxParallelism = 8;

    /// <summary>Memoizes rule optimization across all precompiled programs.</summary>
    private static readonly OptimizedRuleCache s_optimizedRules = new();

    /// <summary>Returns how many programs to precompile concurrently.</summary>
    public static int Parallelism() => Math.Min(Environment.ProcessorCount, MaxParallelism);

    /// <summary>Returns the variable name for the named syscall's number.</summary>
    public static string SyscallVarName(string name) => SyscallVarPrefix + name;

    internal static bool IsSyscallVarName(string varName) => varName.StartsWith(SyscallVarPrefix, StringComparison.Ordinal);

    /// <summary>
    /// Compiles the program fn returns, with variables whose values are
    /// known only at runtime. Compiles twice with different placeholder
    /// values and checks that the variables show up at the same offsets and
    /// that all other bytecode is identical. Throws
    /// <see cref="SeccompException"/> with Go's message on failure.
    /// </summary>
    public static Program Precompile(string name, IReadOnlyList<string> varNames, Func<Values, Gvx.Seccomp.Program> fn)
    {
        var unique = new HashSet<string>(varNames, StringComparer.Ordinal);
        if (unique.Count != varNames.Count)
        {
            throw new SeccompException($"non-unique variable names: [{string.Join(' ', varNames.Select(GoText.Quote))}]");
        }
        string[] sorted = [.. varNames.Order(StringComparer.Ordinal)];

        // Recognizable placeholders; a legitimate clash shows up as a mismatch below.
        const uint varStart1 = 0x13371337, varStart2 = 0x42424243;
        Values values1 = Placeholders(sorted, varStart1), values2 = Placeholders(sorted, varStart2);
        Program program1 = PrecompileOnce(name, values1, fn);
        Program program2 = PrecompileOnce(name, values2, fn);

        foreach (string v in sorted)
        {
            int[] o1 = program1.VarOffsets.GetValueOrDefault(v) ?? [], o2 = program2.VarOffsets.GetValueOrDefault(v) ?? [];
            if (o1.Length != o2.Length)
            {
                throw new SeccompException($"var {GoText.Quote(v)} has different number of offsets depending on its value: with value 0x{values1[v]:x8} it showed up {o1.Length} times, but with value {values2[v]} it showed up {o2.Length} times");
            }
            if (!o1.AsSpan().SequenceEqual(o2))
            {
                throw new SeccompException($"var {GoText.Quote(v)} has different offsets depending on its value: with value 0x{values1[v]:x8} it showed up at offsets [{string.Join(' ', o1)}], but with value {values2[v]} it showed up at offsets [{string.Join(' ', o2)}]");
            }
        }
        if (program1.Bytecode32.Length != program2.Bytecode32.Length)
        {
            throw new SeccompException($"compiled programs do not have the same bytecode size: {program1.Bytecode32.Length} vs {program2.Bytecode32.Length}");
        }
        var known = new SortedSet<int>();
        foreach (string v in sorted)
        {
            known.UnionWith(program1.VarOffsets.GetValueOrDefault(v) ?? []);
        }
        for (int i = 0; i < program1.Bytecode32.Length; i++)
        {
            if (!known.Contains(i) && program1.Bytecode32[i] != program2.Bytecode32[i])
            {
                throw new SeccompException($"compiled programs do not have the same bytecode at uint32 offset {i} (which is not any of the offsets where a variable shows up: map[{string.Join(' ', known.Select(k => $"{k}:{{}}"))}])");
            }
        }
        return program1;
    }

    private static Values Placeholders(string[] names, uint start)
    {
        var v = new Values();
        foreach (string n in names)
        {
            v[n] = start;
            start += 2;
        }
        return v;
    }

    private static Program PrecompileOnce(string name, Values values, Func<Values, Gvx.Seccomp.Program> fn)
    {
        Gvx.Seccomp.Program prog = fn(values);
        prog.Options.RuleCache ??= s_optimizedRules;
        if (CheckSyscallVarsPrecompilable(prog, values) is { } err)
        {
            throw new SeccompException(err);
        }
        Instruction[] insns = prog.Build(out _);
        if (Gvx.Log.IsLogging(LogLevel.Debug))
        {
            Gvx.Log.Debugf($"Compiled program with values {values} ({insns.Length} instructions):");
            for (int i = 0; i < insns.Length; i++)
            {
                Gvx.Log.Debugf($"  {i:D4}: {insns[i]}\n");
            }
        }
        uint[] bytecode32 = InstructionsToUint32Slice(insns);
        Dictionary<string, int[]?> varOffsets = GetVarOffsets(bytecode32, values);

        // Offsets in the non-optimized program, computed only when a variable
        // is missing from the optimized one.
        Dictionary<string, int[]?>? nonOptimized = null;
        foreach (string varName in values.Keys)
        {
            if (varOffsets.TryGetValue(varName, out int[]? o) && o is { Length: > 0 })
            {
                continue;
            }
            // A variable that only the optimizer removed (for example, ORed
            // with MatchAll) is fine; one absent from both programs is not.
            if (nonOptimized is null)
            {
                if (prog.Options.SkipOptimizations)
                {
                    nonOptimized = varOffsets;
                }
                else
                {
                    // Go copies the pointer here, so this also changes prog.
                    prog.Options.SkipOptimizations = true;
                    try
                    {
                        nonOptimized = GetVarOffsets(InstructionsToUint32Slice(prog.Build(out _)), values);
                    }
                    catch (SeccompException e)
                    {
                        throw new SeccompException($"cannot compute variable offsets for the non-optimized version of the program: cannot build seccomp program with optimizations disabled: {e.Message}", e);
                    }
                }
            }
            if (!nonOptimized.TryGetValue(varName, out int[]? n) || n is not { Length: > 0 })
            {
                throw new SeccompException($"var {GoText.Quote(varName)} does not show up in the BPF bytecode");
            }
            varOffsets[varName] = null;
        }
        return new Program { Name = name, Bytecode32 = bytecode32, VarOffsets = varOffsets };
    }

    private static Dictionary<string, int[]?> GetVarOffsets(uint[] bytecode32, Values values)
    {
        var offsets = new Dictionary<string, int[]?>(StringComparer.Ordinal);
        foreach ((string name, uint value) in values)
        {
            var list = new List<int>();
            for (int i = 0; i < bytecode32.Length; i++)
            {
                if (bytecode32[i] == value)
                {
                    list.Add(i);
                }
            }
            if (list.Count > 0)
            {
                offsets[name] = [.. list];
            }
        }
        return offsets;
    }

    private static uint[] InstructionsToUint32Slice(Instruction[] insns)
    {
        ReadOnlySpan<byte> bytecode = BpfPkg.ToBytecode(insns);
        var words = new uint[bytecode.Length / 4];
        for (int i = 0; i < words.Length; i++)
        {
            words[i] = BitConverter.IsLittleEndian
                ? BinaryPrimitives.ReadUInt32LittleEndian(bytecode[(i * 4)..])
                : BinaryPrimitives.ReadUInt32BigEndian(bytecode[(i * 4)..]);
        }
        return words;
    }

    internal static Instruction[] Uint32SliceToInstructions(uint[] bytecode32)
    {
        byte[] bytecode = new byte[bytecode32.Length * 4];
        System.Runtime.InteropServices.MemoryMarshal.AsBytes(bytecode32.AsSpan()).CopyTo(bytecode);
        try
        {
            return BpfPkg.ParseBytecode(bytecode);
        }
        catch (FormatException e)
        {
            throw new SeccompException(e.Message, e);
        }
    }

    /// <summary>Returns the error text if prog cannot be precompiled with values' syscall variables, or null.</summary>
    private static string? CheckSyscallVarsPrecompilable(Gvx.Seccomp.Program prog, Values values)
    {
        var varSysnos = new HashSet<ulong>();
        foreach ((string name, uint value) in values)
        {
            if (!IsSyscallVarName(name))
            {
                continue;
            }
            if (value < MinSyscallVarValue || value >= MaxSyscallVarValue)
            {
                return $"syscall number variable {GoText.Quote(name)} has placeholder value {value}, which is not within [{MinSyscallVarValue}, {MaxSyscallVarValue})";
            }
            varSysnos.Add(value);
        }
        if (varSysnos.Count == 0)
        {
            return null;
        }
        foreach (RuleSet rs in prog.RuleSets)
        {
            foreach (ulong sysno in rs.Rules.Sysnos())
            {
                if (!varSysnos.Contains(sysno) && sysno >= MinSyscallVarValue && sysno < MaxSyscallVarValue)
                {
                    return $"program has a rule for syscall number {sysno}, which is within [{MinSyscallVarValue}, {MaxSyscallVarValue}); this is not supported in programs with syscall number variables";
                }
            }
        }
        return null;
    }

    /// <summary>Returns the syscall numbers of the syscalls the host may use.</summary>
    public static Dictionary<string, ulong> HostSupportedVariableSyscallNumbers(IEnumerable<VarSyscall> syscalls)
    {
        var sn = new Dictionary<string, ulong>(StringComparer.Ordinal);
        foreach (VarSyscall s in syscalls)
        {
            (ulong sysno, bool ok) = s.HostSysno();
            if (ok)
            {
                sn[s.Name] = sysno;
            }
        }
        return sn;
    }

    /// <summary>Returns arbitrary renderable numbers for all syscalls.</summary>
    public static Dictionary<string, ulong> AllVarSyscallNumbers(IEnumerable<VarSyscall> syscalls) =>
        PrecompileSyscallNumbers([.. syscalls.Select(s => s.Name)]);

    /// <summary>Returns renderable numbers for the named syscalls, in name order from MinSyscallVarValue.</summary>
    public static Dictionary<string, ulong> PrecompileSyscallNumbers(params string[] names)
    {
        var sn = new Dictionary<string, ulong>(StringComparer.Ordinal);
        int i = 0;
        foreach (string n in names.Order(StringComparer.Ordinal))
        {
            sn[n] = MinSyscallVarValue + (ulong)i++;
        }
        return sn;
    }

    /// <summary>Returns the sorted, comma-joined syscall names: a configuration key (Go: VarSyscallNumbers.Key).</summary>
    public static string Key(IReadOnlyDictionary<string, ulong> sn) => string.Join(",", sn.Keys.Order(StringComparer.Ordinal));

    /// <summary>Sets the syscall number variables of the syscalls in sn (Go: VarSyscallNumbers.SetVars).</summary>
    public static void SetVars(IReadOnlyDictionary<string, ulong> sn, Values vars)
    {
        foreach ((string name, ulong sysno) in sn)
        {
            vars.SetSyscall(name, sysno);
        }
    }

    /// <summary>Returns the rules of the syscalls present in sn, numbered by the variables in vars.</summary>
    public static SyscallRules VarSyscallRules(IEnumerable<VarSyscall> syscalls, IReadOnlyDictionary<string, ulong> sn, Values vars)
    {
        var rules = new SyscallRules();
        foreach (VarSyscall s in syscalls)
        {
            if (sn.ContainsKey(s.Name))
            {
                rules.Add(vars.GetSyscall(s.Name), s.Rule);
            }
        }
        return rules;
    }
}
