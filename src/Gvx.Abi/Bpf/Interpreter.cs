// Port of pkg/bpf/interpreter.go (Exec, InstrumentedExec, ExecutionMetrics)
// and pkg/bpf/input_bytes.go.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace Gvx.Bpf;

/// <summary>
/// A byte order for input loads (Go: bpf.Endianness). Exec is generic over
/// it, so the JIT emits one specialized loop per byte order, as Go does.
/// </summary>
public interface IEndianness
{
    /// <summary>Reads a 32-bit value at p. The caller guarantees 4 readable bytes.</summary>
    static abstract uint Load32(ref byte p);

    /// <summary>Reads a 16-bit value at p. The caller guarantees 2 readable bytes.</summary>
    static abstract ushort Load16(ref byte p);
}

/// <summary>Big-endian input loads.</summary>
public readonly struct BigEndian : IEndianness
{
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint Load32(ref byte p)
    {
        uint v = Unsafe.ReadUnaligned<uint>(ref p);
        return BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(v) : v;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ushort Load16(ref byte p)
    {
        ushort v = Unsafe.ReadUnaligned<ushort>(ref p);
        return BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(v) : v;
    }
}

/// <summary>Little-endian input loads.</summary>
public readonly struct LittleEndian : IEndianness
{
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint Load32(ref byte p)
    {
        uint v = Unsafe.ReadUnaligned<uint>(ref p);
        return BitConverter.IsLittleEndian ? v : BinaryPrimitives.ReverseEndianness(v);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ushort Load16(ref byte p)
    {
        ushort v = Unsafe.ReadUnaligned<ushort>(ref p);
        return BitConverter.IsLittleEndian ? v : BinaryPrimitives.ReverseEndianness(v);
    }
}

/// <summary>Host byte order input loads.</summary>
public readonly struct NativeEndian : IEndianness
{
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint Load32(ref byte p) => Unsafe.ReadUnaligned<uint>(ref p);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ushort Load16(ref byte p) => Unsafe.ReadUnaligned<ushort>(ref p);
}

/// <summary>The M registers of the BPF virtual machine.</summary>
[InlineArray(Bpf.ScratchMemRegisters)]
internal struct ScratchMem
{
    private uint _e0;
}

/// <summary>The result of an instrumented execution (Go: bpf.ExecutionMetrics).</summary>
public sealed class ExecutionMetrics
{
    private bool[] _coverage = [];
    private int _coverageLen;
    private bool[] _inputAccessed = [];
    private int _inputLen;

    /// <summary>The program's return value.</summary>
    public uint ReturnValue { get; set; }

    /// <summary>Per instruction, whether it ran. Its length is the program length.</summary>
    public Span<bool> Coverage => _coverage.AsSpan(0, _coverageLen);

    /// <summary>Per input byte, whether the program read it.</summary>
    public Span<bool> InputAccessed => _inputAccessed.AsSpan(0, _inputLen);

    /// <summary>
    /// Resizes and clears the buffers, reusing them when they are large
    /// enough, as Go reslices within capacity.
    /// </summary>
    internal void Reset(int coverage, int input)
    {
        ReturnValue = 0;
        if (_coverage.Length < coverage)
        {
            _coverage = new bool[coverage];
        }
        else
        {
            Array.Clear(_coverage, 0, coverage);
        }
        _coverageLen = coverage;
        if (_inputAccessed.Length < input)
        {
            _inputAccessed = new bool[input];
        }
        else
        {
            Array.Clear(_inputAccessed, 0, input);
        }
        _inputLen = input;
    }

    /// <summary>Returns a human-readable summary, as Go's String does.</summary>
    public override string ToString()
    {
        int executed = 0;
        foreach (bool c in Coverage)
        {
            if (c)
            {
                executed++;
            }
        }
        return $"returned {ReturnValue}, covered {executed}/{_coverageLen} instructions ({Ranges(Coverage)}), read input bytes {Ranges(InputAccessed)} ({_inputLen} total input bytes)";
    }

    private static string Ranges(ReadOnlySpan<bool> s)
    {
        if (s.IsEmpty)
        {
            return "empty";
        }
        if (!s.Contains(true))
        {
            return "none";
        }
        if (!s.Contains(false))
        {
            return "all";
        }
        var sb = new StringBuilder();
        int first = -1;
        for (int i = 0; i <= s.Length; i++)
        {
            if (i < s.Length && s[i])
            {
                if (first == -1)
                {
                    first = i;
                }
                continue;
            }
            if (first != -1)
            {
                if (sb.Length != 0)
                {
                    sb.Append(',');
                }
                sb.Append(first);
                if (first != i - 1)
                {
                    sb.Append('-').Append(i - 1);
                }
                first = -1;
            }
        }
        return sb.ToString();
    }
}

public static partial class Bpf
{
    /// <summary>
    /// Runs p over input. Returns false with the error on a runtime fault.
    /// Allocates nothing.
    /// </summary>
    public static bool TryExec<TEndian>(Program p, ReadOnlySpan<byte> input, out uint result, out Error error)
        where TEndian : IEndianness
    {
        int code = Run<TEndian, NoMetrics>(p.Code ?? [], input, out result, out int pc, null);
        if (code < 0)
        {
            error = default;
            return true;
        }
        error = new Error(code, pc);
        return false;
    }

    /// <summary>Runs p over the bytes of data, such as a seccomp_data struct.</summary>
    public static bool TryExec<TEndian, TData>(Program p, in TData data, out uint result, out Error error)
        where TEndian : IEndianness
        where TData : unmanaged =>
        TryExec<TEndian>(p, MemoryMarshal.AsBytes(new ReadOnlySpan<TData>(in data)), out result, out error);

    /// <summary>Runs p over input; throws <see cref="BpfException"/> on a runtime fault.</summary>
    public static uint Exec<TEndian>(Program p, ReadOnlySpan<byte> input) where TEndian : IEndianness
    {
        if (!TryExec<TEndian>(p, input, out uint result, out Error e))
        {
            throw new BpfException(e);
        }
        return result;
    }

    /// <summary>
    /// Runs p over input while recording executed instructions and read
    /// input bytes. Returns new metrics; partial metrics remain on error.
    /// </summary>
    public static ExecutionMetrics InstrumentedExec<TEndian>(Program p, ReadOnlySpan<byte> input, out Error? error)
        where TEndian : IEndianness
    {
        var metrics = new ExecutionMetrics();
        error = InstrumentedExecWithMetrics<TEndian>(p, input, metrics);
        return metrics;
    }

    /// <summary>
    /// Runs p over input and records metrics into metrics, reusing its
    /// buffers. Returns null on success, or the error; partial metrics
    /// remain on error.
    /// </summary>
    public static Error? InstrumentedExecWithMetrics<TEndian>(Program p, ReadOnlySpan<byte> input, ExecutionMetrics metrics)
        where TEndian : IEndianness
    {
        Instruction[] insns = p.Code ?? [];
        metrics.Reset(insns.Length, input.Length);
        int code = Run<TEndian, WithMetrics>(insns, input, out uint result, out int pc, metrics);
        if (code < 0)
        {
            metrics.ReturnValue = result;
            return null;
        }
        return new Error(code, pc);
    }

    /// <summary>Dense opcode numbers, so that the interpreter switch compiles to one jump table.</summary>
    internal enum Op : ushort
    {
        LdImmW,
        LdAbsW,
        LdAbsH,
        LdAbsB,
        LdIndW,
        LdIndH,
        LdIndB,
        LdMemW,
        LdLenW,
        LdxImmW,
        LdxMemW,
        LdxLenW,
        LdxMshB,
        St,
        Stx,
        AluAddK,
        AluAddX,
        AluSubK,
        AluSubX,
        AluMulK,
        AluMulX,
        AluDivK,
        AluDivX,
        AluOrK,
        AluOrX,
        AluAndK,
        AluAndX,
        AluLshK,
        AluLshX,
        AluRshK,
        AluRshX,
        AluNeg,
        AluModK,
        AluModX,
        AluXorK,
        AluXorX,
        JmpJa,
        JmpJeqK,
        JmpJeqX,
        JmpJgtK,
        JmpJgtX,
        JmpJgeK,
        JmpJgeX,
        JmpJsetK,
        JmpJsetX,
        RetK,
        RetA,
        MiscTax,
        MiscTxa,
        Invalid,
    }

    /// <summary>Maps the low byte of a valid opcode to its <see cref="Op"/>.</summary>
    private static readonly byte[] s_denseOps = BuildDenseOps();

    private static byte[] BuildDenseOps()
    {
        byte[] t = new byte[256];
        t.AsSpan().Fill((byte)Op.Invalid);
        t[Ld | Imm | W] = (byte)Op.LdImmW;
        t[Ld | Abs | W] = (byte)Op.LdAbsW;
        t[Ld | Abs | H] = (byte)Op.LdAbsH;
        t[Ld | Abs | B] = (byte)Op.LdAbsB;
        t[Ld | Ind | W] = (byte)Op.LdIndW;
        t[Ld | Ind | H] = (byte)Op.LdIndH;
        t[Ld | Ind | B] = (byte)Op.LdIndB;
        t[Ld | Mem | W] = (byte)Op.LdMemW;
        t[Ld | Len | W] = (byte)Op.LdLenW;
        t[Ldx | Imm | W] = (byte)Op.LdxImmW;
        t[Ldx | Mem | W] = (byte)Op.LdxMemW;
        t[Ldx | Len | W] = (byte)Op.LdxLenW;
        t[Ldx | Msh | B] = (byte)Op.LdxMshB;
        t[St] = (byte)Op.St;
        t[Stx] = (byte)Op.Stx;
        t[Alu | Add | K] = (byte)Op.AluAddK;
        t[Alu | Add | X] = (byte)Op.AluAddX;
        t[Alu | Sub | K] = (byte)Op.AluSubK;
        t[Alu | Sub | X] = (byte)Op.AluSubX;
        t[Alu | Mul | K] = (byte)Op.AluMulK;
        t[Alu | Mul | X] = (byte)Op.AluMulX;
        t[Alu | Div | K] = (byte)Op.AluDivK;
        t[Alu | Div | X] = (byte)Op.AluDivX;
        t[Alu | Or | K] = (byte)Op.AluOrK;
        t[Alu | Or | X] = (byte)Op.AluOrX;
        t[Alu | And | K] = (byte)Op.AluAndK;
        t[Alu | And | X] = (byte)Op.AluAndX;
        t[Alu | Lsh | K] = (byte)Op.AluLshK;
        t[Alu | Lsh | X] = (byte)Op.AluLshX;
        t[Alu | Rsh | K] = (byte)Op.AluRshK;
        t[Alu | Rsh | X] = (byte)Op.AluRshX;
        t[Alu | Neg] = (byte)Op.AluNeg;
        t[Alu | Mod | K] = (byte)Op.AluModK;
        t[Alu | Mod | X] = (byte)Op.AluModX;
        t[Alu | Xor | K] = (byte)Op.AluXorK;
        t[Alu | Xor | X] = (byte)Op.AluXorX;
        t[Jmp | Ja] = (byte)Op.JmpJa;
        t[Jmp | Jeq | K] = (byte)Op.JmpJeqK;
        t[Jmp | Jeq | X] = (byte)Op.JmpJeqX;
        t[Jmp | Jgt | K] = (byte)Op.JmpJgtK;
        t[Jmp | Jgt | X] = (byte)Op.JmpJgtX;
        t[Jmp | Jge | K] = (byte)Op.JmpJgeK;
        t[Jmp | Jge | X] = (byte)Op.JmpJgeX;
        t[Jmp | Jset | K] = (byte)Op.JmpJsetK;
        t[Jmp | Jset | X] = (byte)Op.JmpJsetX;
        t[Ret | K] = (byte)Op.RetK;
        t[Ret | A] = (byte)Op.RetA;
        t[Misc | Tax] = (byte)Op.MiscTax;
        t[Misc | Txa] = (byte)Op.MiscTxa;
        return t;
    }

    /// <summary>Returns insns with each opcode replaced by its <see cref="Op"/>.</summary>
    internal static Instruction[] DenseCode(Instruction[] insns)
    {
        var code = new Instruction[insns.Length];
        for (int i = 0; i < insns.Length; i++)
        {
            Instruction ins = insns[i];
            ins.OpCode = ins.OpCode > 0xff ? (ushort)Op.Invalid : s_denseOps[ins.OpCode];
            code[i] = ins;
        }
        return code;
    }

    /// <summary>Marks n bytes at offset as read. The caller has checked the bounds.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void MarkInputRead(Span<bool> accessed, uint offset, int n)
    {
        if ((long)offset + n > accessed.Length)
        {
            ThrowBadRead(offset, n, accessed.Length);
        }
        for (int i = 0; i < n; i++)
        {
            accessed[(int)offset + i] = true;
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowBadRead(uint offset, int n, int len) =>
        throw new InvalidOperationException($"invalid offset or number of bytes read: offset={offset} bytesRead={n} len={len}");

    /// <summary>Compile-time switch for instrumentation in <see cref="Run"/>.</summary>
    private interface IMetricsMode
    {
        static abstract bool Enabled { get; }
    }

    private readonly struct NoMetrics : IMetricsMode
    {
        public static bool Enabled => false;
    }

    private readonly struct WithMetrics : IMetricsMode
    {
        public static bool Enabled => true;
    }

    /// <summary>
    /// The interpreter loop. Returns -1 with result set on a return
    /// instruction, or an error code with pc set. TMetrics is a struct, so the
    /// JIT drops every metrics branch from the plain Exec specialization.
    /// </summary>
    /// <remarks>
    /// Input loads use <see cref="Unsafe.Add{T}(ref T, nint)"/> from the start
    /// of input. Each load first checks, in 64 bits so that nothing wraps,
    /// that offset + size is at most input.Length; the offset is a zero
    /// extended uint, so the read stays inside input. M register indexes are
    /// bounds checked by the inline array indexer, and Compile already
    /// rejects K of 16 or more.
    /// </remarks>
    private static int Run<TEndian, TMetrics>(Instruction[] insns, ReadOnlySpan<byte> input, out uint result, out int errPC, ExecutionMetrics? metrics)
        where TEndian : IEndianness
        where TMetrics : IMetricsMode
    {
        // The out parameters are written only at exits, so that pc, A, and X
        // stay in registers.
        ScratchMem m = default;
        uint a = 0, x = 0;
        int pc, code;
        ref byte start = ref MemoryMarshal.GetReference(input);
        Span<bool> coverage = TMetrics.Enabled ? metrics!.Coverage : default;
        Span<bool> accessed = TMetrics.Enabled ? metrics!.InputAccessed : default;
        for (pc = 0; (uint)pc < (uint)insns.Length; pc++)
        {
            if (TMetrics.Enabled)
            {
                coverage[pc] = true;
            }
            Instruction i = insns[pc];
            switch ((Op)i.OpCode)
            {
                case Op.LdImmW:
                    a = i.K;
                    break;
                case Op.LdAbsW:
                    if ((ulong)i.K + 4 > (ulong)input.Length)
                    {
                        code = InvalidLoad;
                        goto Fail;
                    }
                    a = TEndian.Load32(ref Unsafe.Add(ref start, (nint)i.K));
                    if (TMetrics.Enabled)
                    {
                        MarkInputRead(accessed, i.K, 4);
                    }
                    break;
                case Op.LdAbsH:
                    if ((ulong)i.K + 2 > (ulong)input.Length)
                    {
                        code = InvalidLoad;
                        goto Fail;
                    }
                    a = TEndian.Load16(ref Unsafe.Add(ref start, (nint)i.K));
                    if (TMetrics.Enabled)
                    {
                        MarkInputRead(accessed, i.K, 2);
                    }
                    break;
                case Op.LdAbsB:
                    if ((ulong)i.K >= (ulong)input.Length)
                    {
                        code = InvalidLoad;
                        goto Fail;
                    }
                    a = Unsafe.Add(ref start, (nint)i.K);
                    if (TMetrics.Enabled)
                    {
                        MarkInputRead(accessed, i.K, 1);
                    }
                    break;
                case Op.LdIndW:
                {
                    uint off = x + i.K;
                    if ((ulong)off + 4 > (ulong)input.Length)
                    {
                        code = InvalidLoad;
                        goto Fail;
                    }
                    a = TEndian.Load32(ref Unsafe.Add(ref start, (nint)off));
                    if (TMetrics.Enabled)
                    {
                        MarkInputRead(accessed, off, 4);
                    }
                    break;
                }
                case Op.LdIndH:
                {
                    uint off = x + i.K;
                    if ((ulong)off + 2 > (ulong)input.Length)
                    {
                        code = InvalidLoad;
                        goto Fail;
                    }
                    a = TEndian.Load16(ref Unsafe.Add(ref start, (nint)off));
                    if (TMetrics.Enabled)
                    {
                        MarkInputRead(accessed, off, 2);
                    }
                    break;
                }
                case Op.LdIndB:
                {
                    uint off = x + i.K;
                    if ((ulong)off >= (ulong)input.Length)
                    {
                        code = InvalidLoad;
                        goto Fail;
                    }
                    a = Unsafe.Add(ref start, (nint)off);
                    if (TMetrics.Enabled)
                    {
                        MarkInputRead(accessed, off, 1);
                    }
                    break;
                }
                case Op.LdMemW:
                    a = m[(int)i.K];
                    break;
                case Op.LdLenW:
                    a = (uint)input.Length;
                    break;
                case Op.LdxImmW:
                    x = i.K;
                    break;
                case Op.LdxMemW:
                    x = m[(int)i.K];
                    break;
                case Op.LdxLenW:
                    x = (uint)input.Length;
                    break;
                case Op.LdxMshB:
                    if ((ulong)i.K >= (ulong)input.Length)
                    {
                        code = InvalidLoad;
                        goto Fail;
                    }
                    if (TMetrics.Enabled)
                    {
                        MarkInputRead(accessed, i.K, 1);
                    }
                    x = 4 * (uint)(Unsafe.Add(ref start, (nint)i.K) & 0xf);
                    break;
                case Op.St:
                    m[(int)i.K] = a;
                    break;
                case Op.Stx:
                    m[(int)i.K] = x;
                    break;
                case Op.AluAddK:
                    a += i.K;
                    break;
                case Op.AluAddX:
                    a += x;
                    break;
                case Op.AluSubK:
                    a -= i.K;
                    break;
                case Op.AluSubX:
                    a -= x;
                    break;
                case Op.AluMulK:
                    a *= i.K;
                    break;
                case Op.AluMulX:
                    a *= x;
                    break;
                case Op.AluDivK:
                    // Compile rejects K == 0.
                    a /= i.K;
                    break;
                case Op.AluDivX:
                    if (x == 0)
                    {
                        code = DivisionByZero;
                        goto Fail;
                    }
                    a /= x;
                    break;
                case Op.AluOrK:
                    a |= i.K;
                    break;
                case Op.AluOrX:
                    a |= x;
                    break;
                case Op.AluAndK:
                    a &= i.K;
                    break;
                case Op.AluAndX:
                    a &= x;
                    break;
                // Go shifts by 32 or more yield 0; C# masks the count to 5 bits.
                case Op.AluLshK:
                    a = i.K < 32 ? a << (int)i.K : 0;
                    break;
                case Op.AluLshX:
                    a = x < 32 ? a << (int)x : 0;
                    break;
                case Op.AluRshK:
                    a = i.K < 32 ? a >> (int)i.K : 0;
                    break;
                case Op.AluRshX:
                    a = x < 32 ? a >> (int)x : 0;
                    break;
                case Op.AluNeg:
                    a = (uint)-(int)a;
                    break;
                case Op.AluModK:
                    // Compile rejects K == 0.
                    a %= i.K;
                    break;
                case Op.AluModX:
                    if (x == 0)
                    {
                        code = DivisionByZero;
                        goto Fail;
                    }
                    a %= x;
                    break;
                case Op.AluXorK:
                    a ^= i.K;
                    break;
                case Op.AluXorX:
                    a ^= x;
                    break;
                case Op.JmpJa:
                    pc += (int)i.K;
                    break;
                case Op.JmpJeqK:
                    pc += a == i.K ? i.JumpIfTrue : i.JumpIfFalse;
                    break;
                case Op.JmpJeqX:
                    pc += a == x ? i.JumpIfTrue : i.JumpIfFalse;
                    break;
                case Op.JmpJgtK:
                    pc += a > i.K ? i.JumpIfTrue : i.JumpIfFalse;
                    break;
                case Op.JmpJgtX:
                    pc += a > x ? i.JumpIfTrue : i.JumpIfFalse;
                    break;
                case Op.JmpJgeK:
                    pc += a >= i.K ? i.JumpIfTrue : i.JumpIfFalse;
                    break;
                case Op.JmpJgeX:
                    pc += a >= x ? i.JumpIfTrue : i.JumpIfFalse;
                    break;
                case Op.JmpJsetK:
                    pc += (a & i.K) != 0 ? i.JumpIfTrue : i.JumpIfFalse;
                    break;
                case Op.JmpJsetX:
                    pc += (a & x) != 0 ? i.JumpIfTrue : i.JumpIfFalse;
                    break;
                case Op.RetK:
                    result = i.K;
                    errPC = 0;
                    return -1;
                case Op.RetA:
                    result = a;
                    errPC = 0;
                    return -1;
                case Op.MiscTax:
                    x = a;
                    break;
                case Op.MiscTxa:
                    a = x;
                    break;
                default:
                    code = InvalidOpcode;
                        goto Fail;
            }
        }
        code = InvalidEndOfProgram;
    Fail:
        result = 0;
        errPC = pc;
        return code;
    }
}
