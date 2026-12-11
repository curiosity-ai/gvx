// Port of pkg/bpf/bpf.go, pkg/bpf/bpf_unsafe.go, and the validation half of
// pkg/bpf/interpreter.go (Error, Program, Compile).
//
// The *_state_autogen.go files are not ported; checkpointing comes later.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Abi;

namespace Gvx.Bpf;

/// <summary>Package-level constants and functions of pkg/bpf.</summary>
public static partial class Bpf
{
    /// <summary>Maximum number of instructions in a program (Linux BPF_MAXINSNS).</summary>
    public const int MaxInstructions = 4096;

    /// <summary>Number of M registers (Linux BPF_MEMWORDS).</summary>
    public const int ScratchMemRegisters = 16;

    // Instruction class, stored in bits 0-2.
    public const ushort Ld = 0x00;
    public const ushort Ldx = 0x01;
    public const ushort St = 0x02;
    public const ushort Stx = 0x03;
    public const ushort Alu = 0x04;
    public const ushort Jmp = 0x05;
    public const ushort Ret = 0x06;
    public const ushort Misc = 0x07;
    internal const ushort InstructionClassMask = 0x07;

    // Size of a load, stored in bits 3-4.
    public const ushort W = 0x00;
    public const ushort H = 0x08;
    public const ushort B = 0x10;
    internal const ushort LoadSizeMask = 0x18;

    // Source operand for a load, stored in bits 5-7.
    public const ushort Imm = 0x00;
    public const ushort Abs = 0x20;
    public const ushort Ind = 0x40;
    public const ushort Mem = 0x60;
    public const ushort Len = 0x80;
    public const ushort Msh = 0xa0;
    internal const ushort LoadModeMask = 0xe0;

    // Source operands for arithmetic, jump, and return instructions.
    public const ushort K = 0x00;
    public const ushort X = 0x08;
    public const ushort A = 0x10;
    internal const ushort OperandMask = K | X | A;
    internal const ushort SrcAluJmpMask = 0x08;
    internal const ushort SrcRetMask = 0x18;

    // Arithmetic instructions, stored in bits 4-7.
    public const ushort Add = 0x00;
    public const ushort Sub = 0x10;
    public const ushort Mul = 0x20;
    public const ushort Div = 0x30;
    public const ushort Or = 0x40;
    public const ushort And = 0x50;
    public const ushort Lsh = 0x60;
    public const ushort Rsh = 0x70;
    public const ushort Neg = 0x80;
    public const ushort Mod = 0x90;
    public const ushort Xor = 0xa0;
    internal const ushort AluMask = 0xf0;

    // Jump instructions, stored in bits 4-7.
    public const ushort Ja = 0x00;
    public const ushort Jeq = 0x10;
    public const ushort Jgt = 0x20;
    public const ushort Jge = 0x30;
    public const ushort Jset = 0x40;
    internal const ushort JmpMask = 0xf0;

    // Miscellaneous instructions, stored in bits 3-7.
    public const ushort Tax = 0x00;
    public const ushort Txa = 0x80;
    internal const ushort MiscMask = 0xf8;

    // Masks for bits that should be zero.
    internal const ushort UnusedBitsMask = 0xff00;
    internal const ushort StoreUnusedBitsMask = 0xf8;
    internal const ushort RetUnusedBitsMask = 0xe0;

    // Possible values for Error.Code.
    public const int DivisionByZero = 0;
    public const int InvalidEndOfProgram = 1;
    public const int InvalidInstructionCount = 2;
    public const int InvalidJumpTarget = 3;
    public const int InvalidLoad = 4;
    public const int InvalidOpcode = 5;
    public const int InvalidRegister = 6;

    /// <summary>Returns an instruction with the given fields.</summary>
    public static Instruction RawInstruction(ushort opCode, byte jumpIfTrue, byte jumpIfFalse, uint k) =>
        new(opCode, jumpIfTrue, jumpIfFalse, k);

    /// <summary>Returns a non-jump instruction.</summary>
    public static Instruction Stmt(ushort code, uint k) => new(code, 0, 0, k);

    /// <summary>Returns a jump instruction.</summary>
    public static Instruction Jump(ushort code, uint k, byte jt, byte jf) => new(code, jt, jf, k);

    /// <summary>
    /// Validates insns and, if optimize is set, optimizes them. On failure
    /// returns false with the first error. The program owns a copy of insns.
    /// </summary>
    public static bool TryCompile(ReadOnlySpan<Instruction> insns, bool optimize, out Program program, out Error error)
    {
        program = default;
        if (insns.Length == 0 || insns.Length > MaxInstructions)
        {
            error = new Error(InvalidInstructionCount, insns.Length);
            return false;
        }

        // The last instruction must be a return.
        Instruction last = insns[^1];
        if (last.OpCode != (Ret | K) && last.OpCode != (Ret | A))
        {
            error = new Error(InvalidEndOfProgram, insns.Length - 1);
            return false;
        }

        // Linux also checks that every M load follows a store on every path
        // (net/core/filter.c:check_load_and_stores). M always starts zeroed
        // here, so that check is skipped, as in Go.
        for (int pc = 0; pc < insns.Length; pc++)
        {
            int code = Validate(insns[pc], pc, insns.Length);
            if (code >= 0)
            {
                error = new Error(code, pc);
                return false;
            }
        }

        Instruction[] copy = insns.ToArray();
        program = new Program(optimize ? Optimize(copy) : copy);
        error = default;
        return true;
    }

    /// <summary>Like <see cref="TryCompile"/>, but throws <see cref="BpfException"/> on failure.</summary>
    public static Program Compile(ReadOnlySpan<Instruction> insns, bool optimize)
    {
        if (!TryCompile(insns, optimize, out Program p, out Error e))
        {
            throw new BpfException(e);
        }
        return p;
    }

    /// <summary>Returns the error code for one instruction, or -1 if it is valid.</summary>
    private static int Validate(Instruction i, int pc, int n)
    {
        if ((i.OpCode & UnusedBitsMask) != 0)
        {
            return InvalidOpcode;
        }
        int mode = i.OpCode & LoadModeMask;
        switch (i.OpCode & InstructionClassMask)
        {
            case Ld:
                switch (i.OpCode & LoadSizeMask)
                {
                    case W:
                        if (mode != Imm && mode != Abs && mode != Ind && mode != Mem && mode != Len)
                        {
                            return InvalidOpcode;
                        }
                        if (mode == Mem && i.K >= ScratchMemRegisters)
                        {
                            return InvalidRegister;
                        }
                        break;
                    case H:
                    case B:
                        if (mode != Abs && mode != Ind)
                        {
                            return InvalidOpcode;
                        }
                        break;
                    default:
                        return InvalidOpcode;
                }
                break;
            case Ldx:
                switch (i.OpCode & LoadSizeMask)
                {
                    case W:
                        if (mode != Imm && mode != Mem && mode != Len)
                        {
                            return InvalidOpcode;
                        }
                        if (mode == Mem && i.K >= ScratchMemRegisters)
                        {
                            return InvalidRegister;
                        }
                        break;
                    case B:
                        if (mode != Msh)
                        {
                            return InvalidOpcode;
                        }
                        break;
                    default:
                        return InvalidOpcode;
                }
                break;
            case St:
            case Stx:
                if ((i.OpCode & StoreUnusedBitsMask) != 0)
                {
                    return InvalidOpcode;
                }
                if (i.K >= ScratchMemRegisters)
                {
                    return InvalidRegister;
                }
                break;
            case Alu:
                switch (i.OpCode & AluMask)
                {
                    case Add or Sub or Mul or Or or And or Lsh or Rsh or Xor:
                        break;
                    case Div or Mod:
                        if ((i.OpCode & SrcAluJmpMask) == K && i.K == 0)
                        {
                            return DivisionByZero;
                        }
                        break;
                    case Neg:
                        // Negation doesn't take a source operand.
                        if ((i.OpCode & SrcAluJmpMask) != 0)
                        {
                            return InvalidOpcode;
                        }
                        break;
                    default:
                        return InvalidOpcode;
                }
                break;
            case Jmp:
                switch (i.OpCode & JmpMask)
                {
                    case Ja:
                        if ((i.OpCode & SrcAluJmpMask) != 0)
                        {
                            return InvalidOpcode;
                        }
                        // Compare in 64 bits so that a large K cannot overflow.
                        if ((ulong)pc + i.K + 1 >= (ulong)n)
                        {
                            return InvalidJumpTarget;
                        }
                        break;
                    case Jeq or Jgt or Jge or Jset:
                        if (pc + i.JumpIfTrue + 1 >= n || pc + i.JumpIfFalse + 1 >= n)
                        {
                            return InvalidJumpTarget;
                        }
                        break;
                    default:
                        return InvalidOpcode;
                }
                break;
            case Ret:
                if ((i.OpCode & RetUnusedBitsMask) != 0)
                {
                    return InvalidOpcode;
                }
                int src = i.OpCode & SrcRetMask;
                if (src != K && src != A)
                {
                    return InvalidOpcode;
                }
                break;
            case Misc:
                int misc = i.OpCode & MiscMask;
                if (misc != Tax && misc != Txa)
                {
                    return InvalidOpcode;
                }
                break;
        }
        return -1;
    }

    /// <summary>Returns the raw bytecode of insns without copying (ToBytecode).</summary>
    public static ReadOnlySpan<byte> ToBytecode(ReadOnlySpan<Instruction> insns) => MemoryMarshal.AsBytes(insns);

    /// <summary>
    /// Converts raw bytecode into instructions and checks that they form a
    /// valid program. Throws <see cref="FormatException"/> with Go's message
    /// on failure. Unlike Go, the result is a copy of the bytes.
    /// </summary>
    public static Instruction[] ParseBytecode(ReadOnlySpan<byte> bytecode)
    {
        int size = Unsafe.SizeOf<Instruction>();
        if (bytecode.Length % size != 0)
        {
            throw new FormatException($"bytecode size ({bytecode.Length} bytes) is not a multiple of BPF instruction size of {size} bytes");
        }
        if (bytecode.IsEmpty)
        {
            // Go takes &bytecode[0], which panics on an empty slice.
            throw new IndexOutOfRangeException("index out of range [0] with length 0");
        }
        Instruction[] insns = MemoryMarshal.Cast<byte, Instruction>(bytecode).ToArray();
        if (!TryCompile(insns, false, out _, out Error e))
        {
            throw new FormatException($"not a valid BPF program: {e.Message}");
        }
        return insns;
    }
}

/// <summary>
/// A BPF instruction (Go: bpf.Instruction, a defined type over
/// linux.BPFInstruction). The layout matches the kernel's sock_filter.
/// </summary>
[StructLayout(LayoutKind.Sequential, Size = 8)]
public struct Instruction : IEquatable<Instruction>
{
    /// <summary>The operation to execute.</summary>
    public ushort OpCode;

    /// <summary>Instructions to skip if a conditional jump is true.</summary>
    public byte JumpIfTrue;

    /// <summary>Instructions to skip if a conditional jump is false.</summary>
    public byte JumpIfFalse;

    /// <summary>The constant parameter.</summary>
    public uint K;

    /// <summary>Creates an instruction from its fields.</summary>
    public Instruction(ushort opCode, byte jumpIfTrue, byte jumpIfFalse, uint k)
    {
        OpCode = opCode;
        JumpIfTrue = jumpIfTrue;
        JumpIfFalse = jumpIfFalse;
        K = k;
    }

    public static implicit operator BPFInstruction(Instruction i) =>
        new() { OpCode = i.OpCode, JumpIfTrue = i.JumpIfTrue, JumpIfFalse = i.JumpIfFalse, K = i.K };

    public static implicit operator Instruction(BPFInstruction i) => new(i.OpCode, i.JumpIfTrue, i.JumpIfFalse, i.K);

    /// <summary>Reports whether this instruction is equivalent to other (Go: Equal, not ==).</summary>
    public readonly bool Equal(Instruction other)
    {
        if (OpCode != other.OpCode)
        {
            return false;
        }
        switch (OpCode & Bpf.InstructionClassMask)
        {
            case Bpf.Ld:
            case Bpf.Ldx:
                if ((OpCode & Bpf.LoadModeMask) == Bpf.Len)
                {
                    // Length loads ignore K.
                    return true;
                }
                return K == other.K;
            case Bpf.St:
            case Bpf.Stx:
                return K == other.K;
            case Bpf.Alu:
                if (OpCode == (Bpf.Alu | Bpf.Neg))
                {
                    return true;
                }
                if ((OpCode & Bpf.OperandMask) == Bpf.X)
                {
                    return true;
                }
                if ((OpCode & Bpf.OperandMask) == Bpf.K)
                {
                    return K == other.K;
                }
                break;
            case Bpf.Ret:
                switch (OpCode)
                {
                    case Bpf.Ret | Bpf.A:
                        return true;
                    case Bpf.Ret | Bpf.K:
                        return K == other.K;
                }
                break;
            case Bpf.Jmp:
                if (IsUnconditionalJump())
                {
                    return K == other.K;
                }
                if ((OpCode & Bpf.OperandMask) == Bpf.X)
                {
                    return JumpIfTrue == other.JumpIfTrue && JumpIfFalse == other.JumpIfFalse;
                }
                break;
            case Bpf.Misc:
                if (OpCode == (Bpf.Misc | Bpf.Tax) || OpCode == (Bpf.Misc | Bpf.Txa))
                {
                    return true;
                }
                break;
        }
        return Equals(other);
    }

    /// <summary>Reports whether this is a return instruction.</summary>
    public readonly bool IsReturn() => (OpCode & Bpf.InstructionClassMask) == Bpf.Ret;

    /// <summary>Reports whether this is a jump instruction.</summary>
    public readonly bool IsJump() => (OpCode & Bpf.InstructionClassMask) == Bpf.Jmp;

    /// <summary>Reports whether this is a conditional jump.</summary>
    public readonly bool IsConditionalJump() => IsJump() && (OpCode & Bpf.JmpMask) != Bpf.Ja;

    /// <summary>Reports whether this is an unconditional jump.</summary>
    public readonly bool IsUnconditionalJump() => IsJump() && (OpCode & Bpf.JmpMask) == Bpf.Ja;

    /// <summary>
    /// Returns the offsets this instruction may jump to, or an empty array
    /// (Go: nil) if it is not a jump.
    /// </summary>
    public readonly JumpOffset[] JumpOffsets()
    {
        if (!IsJump())
        {
            return [];
        }
        if (IsConditionalJump())
        {
            return [new(JumpType.JumpTrue, JumpIfTrue), new(JumpType.JumpFalse, JumpIfFalse)];
        }
        return [new(JumpType.JumpDirect, K)];
    }

    /// <summary>Reports whether this instruction modifies register A.</summary>
    public readonly bool ModifiesRegisterA() => (OpCode & Bpf.InstructionClassMask) switch
    {
        Bpf.Ld => true,
        Bpf.Alu => true,
        Bpf.Misc => OpCode == (Bpf.Misc | Bpf.Txa),
        _ => false,
    };

    /// <summary>Reports whether this instruction modifies register X.</summary>
    public readonly bool ModifiesRegisterX() => (OpCode & Bpf.InstructionClassMask) switch
    {
        Bpf.Ldx => true,
        Bpf.Misc => OpCode == (Bpf.Misc | Bpf.Tax),
        _ => false,
    };

    /// <summary>
    /// Reports whether executing this instruction may change the value that
    /// load, an Ld instruction, loads into A.
    /// </summary>
    public readonly bool MayChangeLoad(Instruction load)
    {
        switch (load.OpCode & Bpf.LoadModeMask)
        {
            case Bpf.Ind:
                return ModifiesRegisterX();
            case Bpf.Mem:
                int cls = OpCode & Bpf.InstructionClassMask;
                return (cls == Bpf.St || cls == Bpf.Stx) && K == load.K;
            default:
                return false;
        }
    }

    /// <summary>Returns the decoded instruction, or a bracketed error (Go: String).</summary>
    public override readonly string ToString()
    {
        var sb = new System.Text.StringBuilder();
        string? err = Decoder.Decode(this, -1, sb);
        return err is null ? sb.ToString() : $"[invalid &{GoValue()}: {err}]";
    }

    /// <summary>Formats the fields as Go's %v prints a linux.BPFInstruction value.</summary>
    internal readonly string GoValue() => $"{{{{{{}}}} {OpCode} {JumpIfTrue} {JumpIfFalse} {K}}}";

    public readonly bool Equals(Instruction other) =>
        OpCode == other.OpCode && JumpIfTrue == other.JumpIfTrue && JumpIfFalse == other.JumpIfFalse && K == other.K;

    public override readonly bool Equals(object? obj) => obj is Instruction o && Equals(o);

    public override readonly int GetHashCode() => HashCode.Combine(OpCode, JumpIfTrue, JumpIfFalse, K);

    public static bool operator ==(Instruction a, Instruction b) => a.Equals(b);

    public static bool operator !=(Instruction a, Instruction b) => !a.Equals(b);
}

/// <summary>The kind of jump target an instruction uses.</summary>
public enum JumpType : long
{
    JumpDirect = 0,
    JumpTrue = 1,
    JumpFalse = 2,
}

/// <summary>A possible jump target of an instruction.</summary>
/// <param name="Type">The kind of jump.</param>
/// <param name="Offset">The number of instructions the jump skips.</param>
public readonly record struct JumpOffset(JumpType Type, uint Offset);

/// <summary>An error found while compiling or executing a program (Go: bpf.Error).</summary>
/// <param name="Code">One of the Bpf error codes, such as <see cref="Bpf.InvalidLoad"/>.</param>
/// <param name="PC">The index of the failing instruction.</param>
public readonly record struct Error(int Code, int PC)
{
    private string CodeString() => Code switch
    {
        Bpf.DivisionByZero => "division by zero",
        Bpf.InvalidEndOfProgram => "last instruction must be a return",
        Bpf.InvalidInstructionCount => "invalid number of instructions",
        Bpf.InvalidJumpTarget => "jump target out of bounds",
        Bpf.InvalidLoad => "load out of bounds or violates input alignment requirements",
        Bpf.InvalidOpcode => "invalid instruction opcode",
        Bpf.InvalidRegister => "invalid M register",
        _ => "unknown error",
    };

    /// <summary>The Go error text.</summary>
    public string Message => $"at l{PC}: {CodeString()}";

    public override string ToString() => Message;
}

/// <summary>Thrown by the throwing forms of Compile and Exec.</summary>
public sealed class BpfException(Error error) : Exception(error.Message)
{
    /// <summary>The underlying error.</summary>
    public Error Error { get; } = error;
}

/// <summary>A validated BPF program (Go: bpf.Program).</summary>
public readonly struct Program
{
    internal readonly Instruction[]? Insns;

    /// <summary>Insns with dense opcodes (see Bpf.Op), which the interpreter runs.</summary>
    internal readonly Instruction[]? Code;

    /// <summary>The precompiled form that Exec runs.</summary>
    internal readonly FastProgram? Fast;

    internal Program(Instruction[] insns)
    {
        Insns = insns;
        Code = Bpf.DenseCode(insns);
        Fast = FastProgram.Build(Code);
    }

    /// <summary>
    /// Returns the program of instructions that a checkpoint saved (Go: the
    /// stateify load of Program). They were valid when compiled, so they are
    /// not checked again.
    /// </summary>
    public static Program FromSavedInstructions(Instruction[] insns) => new(insns);

    /// <summary>Returns the number of instructions.</summary>
    public int Length => Insns?.Length ?? 0;

    /// <summary>Returns the program's instructions.</summary>
    public ReadOnlySpan<Instruction> Instructions => Insns;
}
