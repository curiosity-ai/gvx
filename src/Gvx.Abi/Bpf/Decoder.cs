// Port of pkg/bpf/decoder.go.

using System.Text;

namespace Gvx.Bpf;

public static partial class Bpf
{
    /// <summary>Returns p as text, one numbered line per instruction.</summary>
    public static string DecodeProgram(Program p) => DecodeInstructions(p.Instructions);

    /// <summary>
    /// Returns insns as text, one numbered line per instruction. Throws
    /// <see cref="FormatException"/> with Go's message for an invalid instruction.
    /// </summary>
    public static string DecodeInstructions(ReadOnlySpan<Instruction> insns)
    {
        var sb = new StringBuilder();
        for (int line = 0; line < insns.Length; line++)
        {
            sb.Append(line).Append(": ");
            string? err = Decoder.Decode(insns[line], line, sb);
            if (err is not null)
            {
                throw new FormatException(err);
            }
            sb.Append('\n');
        }
        return sb.ToString();
    }

    /// <summary>
    /// Returns one instruction as text. Throws <see cref="FormatException"/>
    /// with Go's message for an invalid instruction.
    /// </summary>
    public static string Decode(Instruction ins)
    {
        var sb = new StringBuilder();
        string? err = Decoder.Decode(ins, -1, sb);
        return err is null ? sb.ToString() : throw new FormatException(err);
    }
}

/// <summary>Instruction to text conversion. Errors are returned as Go's message text.</summary>
internal static class Decoder
{
    /// <summary>Appends ins to w. Returns null, or the error message. line is -1 for a lone instruction.</summary>
    public static string? Decode(Instruction ins, int line, StringBuilder w) => (ins.OpCode & Bpf.InstructionClassMask) switch
    {
        Bpf.Ld => DecodeLd(ins, w),
        Bpf.Ldx => DecodeLdx(ins, w),
        Bpf.St => Done(w.Append("M[").Append(ins.K).Append("] <- A")),
        Bpf.Stx => Done(w.Append("M[").Append(ins.K).Append("] <- X")),
        Bpf.Alu => DecodeAlu(ins, w),
        Bpf.Jmp => DecodeJmp(ins, line, w),
        Bpf.Ret => DecodeRet(ins, w),
        _ => DecodeMisc(ins, w),
    };

    private static string? Done(StringBuilder _) => null;

    private static string Invalid(string what, Instruction ins) => $"invalid BPF {what}: {ins.GoValue()}";

    private static string? DecodeLd(Instruction ins, StringBuilder w)
    {
        w.Append("A <- ");
        switch (ins.OpCode & Bpf.LoadModeMask)
        {
            case Bpf.Imm:
                w.Append(ins.K);
                return null;
            case Bpf.Abs:
                w.Append("P[").Append(ins.K).Append(':');
                break;
            case Bpf.Ind:
                w.Append("P[X+").Append(ins.K).Append(':');
                break;
            case Bpf.Mem:
                w.Append("M[").Append(ins.K).Append(']');
                return null;
            case Bpf.Len:
                w.Append("len");
                return null;
            default:
                return Invalid("LD instruction", ins);
        }
        switch (ins.OpCode & Bpf.LoadSizeMask)
        {
            case Bpf.W:
                w.Append('4');
                break;
            case Bpf.H:
                w.Append('2');
                break;
            case Bpf.B:
                w.Append('1');
                break;
            default:
                return Invalid("LD size", ins);
        }
        w.Append(']');
        return null;
    }

    private static string? DecodeLdx(Instruction ins, StringBuilder w)
    {
        w.Append("X <- ");
        switch (ins.OpCode & Bpf.LoadModeMask)
        {
            case Bpf.Imm:
                w.Append(ins.K);
                return null;
            case Bpf.Mem:
                w.Append("M[").Append(ins.K).Append(']');
                return null;
            case Bpf.Len:
                w.Append("len");
                return null;
            case Bpf.Msh:
                w.Append("4*(P[").Append(ins.K).Append(":1]&0xf)");
                return null;
            default:
                return Invalid("LDX instruction", ins);
        }
    }

    private static string? DecodeAlu(Instruction ins, StringBuilder w)
    {
        int code = ins.OpCode & Bpf.AluMask;
        if (code == Bpf.Neg)
        {
            w.Append("A <- -A");
            return null;
        }
        w.Append("A <- A ");
        string? op = code switch
        {
            Bpf.Add => "+ ",
            Bpf.Sub => "- ",
            Bpf.Mul => "* ",
            Bpf.Div => "/ ",
            Bpf.Or => "| ",
            Bpf.And => "& ",
            Bpf.Lsh => "<< ",
            Bpf.Rsh => ">> ",
            Bpf.Mod => "% ",
            Bpf.Xor => "^ ",
            _ => null,
        };
        if (op is null)
        {
            return Invalid("ALU instruction", ins);
        }
        w.Append(op);
        return DecodeSource(ins, w);
    }

    private static string? DecodeSource(Instruction ins, StringBuilder w)
    {
        // srcAluJmpMask is one bit, so K and X are the only cases.
        if ((ins.OpCode & Bpf.SrcAluJmpMask) == Bpf.K)
        {
            w.Append(ins.K);
        }
        else
        {
            w.Append('X');
        }
        return null;
    }

    private static string? DecodeJmp(Instruction ins, int line, StringBuilder w)
    {
        int code = ins.OpCode & Bpf.JmpMask;
        w.Append("pc += ");
        if (code == Bpf.Ja)
        {
            AppendTarget(w, ins.K, line);
            return null;
        }
        w.Append("(A ");
        string? op = code switch
        {
            Bpf.Jeq => "== ",
            Bpf.Jgt => "> ",
            Bpf.Jge => ">= ",
            Bpf.Jset => "& ",
            _ => null,
        };
        if (op is null)
        {
            // Go reuses the ALU message here.
            return Invalid("ALU instruction", ins);
        }
        w.Append(op);
        DecodeSource(ins, w);
        w.Append(") ? ");
        AppendTarget(w, ins.JumpIfTrue, line);
        w.Append(" : ");
        AppendTarget(w, ins.JumpIfFalse, line);
        return null;
    }

    private static void AppendTarget(StringBuilder w, uint target, int line)
    {
        w.Append(target);
        if (line != -1)
        {
            // Go converts target to int, which is 64 bits wide.
            w.Append(" [").Append((long)target + line + 1).Append(']');
        }
    }

    private static string? DecodeRet(Instruction ins, StringBuilder w)
    {
        w.Append("ret ");
        switch (ins.OpCode & Bpf.SrcRetMask)
        {
            case Bpf.K:
                w.Append(ins.K);
                return null;
            case Bpf.A:
                w.Append('A');
                return null;
            default:
                return Invalid("RET source instruction", ins);
        }
    }

    private static string? DecodeMisc(Instruction ins, StringBuilder w)
    {
        switch (ins.OpCode & Bpf.MiscMask)
        {
            case Bpf.Tax:
                w.Append("X <- A");
                return null;
            case Bpf.Txa:
                w.Append("A <- X");
                return null;
            default:
                // Go reuses the ALU/JMP source message here.
                return Invalid("ALU/JMP source instruction", ins);
        }
    }
}
