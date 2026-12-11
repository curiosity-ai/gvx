// The Exec fast path of pkg/bpf/interpreter.go.
//
// Go interprets the raw instructions. The port precompiles each Program into
// FastInsn entries: dense opcodes, absolute jump targets, and fused
// "load absolute word, then compare with K" pairs, which are the bulk of
// every seccomp filter. Results and error PCs are identical to the plain
// interpreter; tests/golden/bpf checks both against Go.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Gvx.Bpf;

/// <summary>One precompiled instruction of the Exec fast path.</summary>
[StructLayout(LayoutKind.Sequential, Pack = 4)]
internal struct FastInsn
{
    /// <summary>A <see cref="Bpf.Op"/> or a fused <see cref="Bpf.FusedOp"/> value.</summary>
    public ushort Op;

    /// <summary>The absolute true (or unconditional) jump target.</summary>
    public ushort T;

    /// <summary>The absolute false jump target.</summary>
    public ushort F;

    /// <summary>The absolute target when A equals K in a three-way compare.</summary>
    public ushort E;

    /// <summary>K of the instruction, or the load offset of a fused pair.</summary>
    public uint K;

    /// <summary>K of the compare in a fused load and compare.</summary>
    public uint K2;
}

/// <summary>A precompiled program for the Exec fast path.</summary>
internal sealed class FastProgram
{
    public readonly FastInsn[] Insns;

    /// <summary>
    /// The input length from which every absolute load is in bounds:
    /// the largest K + size over all absolute loads, or 0 if there are none.
    /// </summary>
    public readonly long AbsSafeLength;

    private FastProgram(FastInsn[] insns, long absSafeLength)
    {
        Insns = insns;
        AbsSafeLength = absSafeLength;
    }

    /// <summary>Precompiles dense code (see <see cref="Bpf.DenseCode"/>).</summary>
    public static FastProgram Build(Instruction[] dense)
    {
        var fast = new FastInsn[dense.Length];
        long safe = 0;
        for (int pc = 0; pc < dense.Length; pc++)
        {
            Instruction ins = dense[pc];
            var f = new FastInsn { Op = ins.OpCode, K = ins.K };
            var op = (Bpf.Op)ins.OpCode;
            switch (op)
            {
                case Bpf.Op.JmpJa:
                    // Compile bounds pc + K + 1 below the length, at most 4096.
                    f.T = (ushort)(pc + ins.K + 1);
                    break;
                case >= Bpf.Op.JmpJeqK and <= Bpf.Op.JmpJsetX:
                    f.T = (ushort)(pc + ins.JumpIfTrue + 1);
                    f.F = (ushort)(pc + ins.JumpIfFalse + 1);
                    if (IsCompare3(dense, pc))
                    {
                        SetCompare3(ref f, dense, pc);
                        f.Op = (ushort)Bpf.FusedOp.Cmp3K;
                    }
                    break;
                case Bpf.Op.LdAbsW:
                    safe = Math.Max(safe, (long)ins.K + 4);
                    if (IsCompare3(dense, pc + 1))
                    {
                        SetCompare3(ref f, dense, pc + 1);
                        f.Op = (ushort)Bpf.FusedOp.LdAbsWCmp3K;
                        f.K2 = dense[pc + 1].K;
                    }
                    else if (pc + 1 < dense.Length && FuseCompare((Bpf.Op)dense[pc + 1].OpCode) is { } fused)
                    {
                        // A jump to pc + 1 still finds the plain compare there.
                        Instruction j = dense[pc + 1];
                        f.Op = (ushort)fused;
                        f.K2 = j.K;
                        f.T = (ushort)(pc + 1 + j.JumpIfTrue + 1);
                        f.F = (ushort)(pc + 1 + j.JumpIfFalse + 1);
                    }
                    break;
                case Bpf.Op.LdAbsH:
                    safe = Math.Max(safe, (long)ins.K + 2);
                    break;
                case Bpf.Op.LdAbsB or Bpf.Op.LdxMshB:
                    safe = Math.Max(safe, (long)ins.K + 1);
                    break;
            }
            fast[pc] = f;
        }
        return new FastProgram(fast, safe);
    }

    /// <summary>
    /// Reports whether dense[pc] starts a three-way compare: "if A >= K then
    /// fall through" followed by "if A > K", the node shape of seccomp's
    /// binary search over syscall numbers.
    /// </summary>
    private static bool IsCompare3(Instruction[] dense, int pc) =>
        pc + 1 < dense.Length &&
        dense[pc].OpCode == (ushort)Bpf.Op.JmpJgeK && dense[pc].JumpIfTrue == 0 &&
        dense[pc + 1].OpCode == (ushort)Bpf.Op.JmpJgtK && dense[pc + 1].K == dense[pc].K;

    /// <summary>Sets the targets of the three-way compare at pc: less (F), equal (E), greater (T).</summary>
    private static void SetCompare3(ref FastInsn f, Instruction[] dense, int pc)
    {
        Instruction ge = dense[pc], gt = dense[pc + 1];
        f.F = (ushort)(pc + ge.JumpIfFalse + 1);
        f.T = (ushort)(pc + 1 + gt.JumpIfTrue + 1);
        f.E = (ushort)(pc + 1 + gt.JumpIfFalse + 1);
    }

    private static Bpf.FusedOp? FuseCompare(Bpf.Op next) => next switch
    {
        Bpf.Op.JmpJeqK => Bpf.FusedOp.LdAbsWJeqK,
        Bpf.Op.JmpJgtK => Bpf.FusedOp.LdAbsWJgtK,
        Bpf.Op.JmpJgeK => Bpf.FusedOp.LdAbsWJgeK,
        Bpf.Op.JmpJsetK => Bpf.FusedOp.LdAbsWJsetK,
        _ => null,
    };
}

public static partial class Bpf
{
    /// <summary>Fused opcodes; they continue the numbering of <see cref="Op"/>.</summary>
    internal enum FusedOp : ushort
    {
        LdAbsWJeqK = Op.Invalid + 1,
        LdAbsWJgtK,
        LdAbsWJgeK,
        LdAbsWJsetK,
        Cmp3K,
        LdAbsWCmp3K,
    }

    /// <summary>Compile-time switch for absolute load bounds checks in the fast loop.</summary>
    private interface IAbsCheck
    {
        static abstract bool Enabled { get; }
    }

    /// <summary>Every absolute load is known to be in bounds.</summary>
    private readonly struct AbsProven : IAbsCheck
    {
        public static bool Enabled => false;
    }

    /// <summary>Absolute loads check their bounds.</summary>
    private readonly struct AbsChecked : IAbsCheck
    {
        public static bool Enabled => true;
    }

    /// <summary>Runs a precompiled program; see <see cref="Run"/> for the result contract.</summary>
    private static int RunFast<TEndian>(FastProgram? p, ReadOnlySpan<byte> input, out uint result, out int errPC)
        where TEndian : IEndianness
    {
        if (p is null)
        {
            result = 0;
            errPC = 0;
            return InvalidEndOfProgram;
        }
        // One length proof per run covers every absolute load.
        return input.Length >= p.AbsSafeLength
            ? RunFast<TEndian, AbsProven>(p.Insns, input, out result, out errPC)
            : RunFast<TEndian, AbsChecked>(p.Insns, input, out result, out errPC);
    }

    /// <summary>The fast interpreter loop.</summary>
    /// <remarks>
    /// Input loads use <see cref="Unsafe.Add{T}(ref T, nint)"/> from the start
    /// of input. With TAbs = <see cref="AbsChecked"/>, and for every indirect
    /// load, each load first checks in 64 bits that offset + size is at most
    /// input.Length. With <see cref="AbsProven"/>, the caller has checked that
    /// input.Length is at least the largest K + size of any absolute load in
    /// the program, which proves each absolute load in bounds.
    /// </remarks>
    private static int RunFast<TEndian, TAbs>(FastInsn[] code, ReadOnlySpan<byte> input, out uint result, out int errPC)
        where TEndian : IEndianness
        where TAbs : IAbsCheck
    {
        ScratchMem m = default;
        uint a = 0, x = 0;
        int pc = 0, err;
        ref byte start = ref MemoryMarshal.GetReference(input);
        ulong len = (ulong)input.Length;
        while ((uint)pc < (uint)code.Length)
        {
            ref FastInsn i = ref code[pc];
            switch (i.Op)
            {
                case (ushort)FusedOp.LdAbsWJeqK:
                    if (TAbs.Enabled && (ulong)i.K + 4 > len)
                    {
                        err = InvalidLoad;
                        goto Fail;
                    }
                    a = TEndian.Load32(ref Unsafe.Add(ref start, (nint)i.K));
                    pc = a == i.K2 ? i.T : i.F;
                    continue;
                case (ushort)FusedOp.LdAbsWJgtK:
                    if (TAbs.Enabled && (ulong)i.K + 4 > len)
                    {
                        err = InvalidLoad;
                        goto Fail;
                    }
                    a = TEndian.Load32(ref Unsafe.Add(ref start, (nint)i.K));
                    pc = a > i.K2 ? i.T : i.F;
                    continue;
                case (ushort)FusedOp.LdAbsWJgeK:
                    if (TAbs.Enabled && (ulong)i.K + 4 > len)
                    {
                        err = InvalidLoad;
                        goto Fail;
                    }
                    a = TEndian.Load32(ref Unsafe.Add(ref start, (nint)i.K));
                    pc = a >= i.K2 ? i.T : i.F;
                    continue;
                case (ushort)FusedOp.LdAbsWJsetK:
                    if (TAbs.Enabled && (ulong)i.K + 4 > len)
                    {
                        err = InvalidLoad;
                        goto Fail;
                    }
                    a = TEndian.Load32(ref Unsafe.Add(ref start, (nint)i.K));
                    pc = (a & i.K2) != 0 ? i.T : i.F;
                    continue;
                case (ushort)FusedOp.Cmp3K:
                    pc = a < i.K ? i.F : a == i.K ? i.E : i.T;
                    continue;
                case (ushort)FusedOp.LdAbsWCmp3K:
                    if (TAbs.Enabled && (ulong)i.K + 4 > len)
                    {
                        err = InvalidLoad;
                        goto Fail;
                    }
                    a = TEndian.Load32(ref Unsafe.Add(ref start, (nint)i.K));
                    pc = a < i.K2 ? i.F : a == i.K2 ? i.E : i.T;
                    continue;
                case (ushort)Op.JmpJeqK:
                    pc = a == i.K ? i.T : i.F;
                    continue;
                case (ushort)Op.JmpJgtK:
                    pc = a > i.K ? i.T : i.F;
                    continue;
                case (ushort)Op.JmpJgeK:
                    pc = a >= i.K ? i.T : i.F;
                    continue;
                case (ushort)Op.JmpJsetK:
                    pc = (a & i.K) != 0 ? i.T : i.F;
                    continue;
                case (ushort)Op.JmpJeqX:
                    pc = a == x ? i.T : i.F;
                    continue;
                case (ushort)Op.JmpJgtX:
                    pc = a > x ? i.T : i.F;
                    continue;
                case (ushort)Op.JmpJgeX:
                    pc = a >= x ? i.T : i.F;
                    continue;
                case (ushort)Op.JmpJsetX:
                    pc = (a & x) != 0 ? i.T : i.F;
                    continue;
                case (ushort)Op.JmpJa:
                    pc = i.T;
                    continue;
                case (ushort)Op.RetK:
                    result = i.K;
                    errPC = 0;
                    return -1;
                case (ushort)Op.RetA:
                    result = a;
                    errPC = 0;
                    return -1;
                case (ushort)Op.LdImmW:
                    a = i.K;
                    break;
                case (ushort)Op.LdAbsW:
                    if (TAbs.Enabled && (ulong)i.K + 4 > len)
                    {
                        err = InvalidLoad;
                        goto Fail;
                    }
                    a = TEndian.Load32(ref Unsafe.Add(ref start, (nint)i.K));
                    break;
                case (ushort)Op.LdAbsH:
                    if (TAbs.Enabled && (ulong)i.K + 2 > len)
                    {
                        err = InvalidLoad;
                        goto Fail;
                    }
                    a = TEndian.Load16(ref Unsafe.Add(ref start, (nint)i.K));
                    break;
                case (ushort)Op.LdAbsB:
                    if (TAbs.Enabled && (ulong)i.K + 1 > len)
                    {
                        err = InvalidLoad;
                        goto Fail;
                    }
                    a = Unsafe.Add(ref start, (nint)i.K);
                    break;
                case (ushort)Op.LdIndW:
                {
                    uint off = x + i.K;
                    if ((ulong)off + 4 > len)
                    {
                        err = InvalidLoad;
                        goto Fail;
                    }
                    a = TEndian.Load32(ref Unsafe.Add(ref start, (nint)off));
                    break;
                }
                case (ushort)Op.LdIndH:
                {
                    uint off = x + i.K;
                    if ((ulong)off + 2 > len)
                    {
                        err = InvalidLoad;
                        goto Fail;
                    }
                    a = TEndian.Load16(ref Unsafe.Add(ref start, (nint)off));
                    break;
                }
                case (ushort)Op.LdIndB:
                {
                    uint off = x + i.K;
                    if ((ulong)off + 1 > len)
                    {
                        err = InvalidLoad;
                        goto Fail;
                    }
                    a = Unsafe.Add(ref start, (nint)off);
                    break;
                }
                case (ushort)Op.LdMemW:
                    a = m[(int)i.K];
                    break;
                case (ushort)Op.LdLenW:
                    a = (uint)input.Length;
                    break;
                case (ushort)Op.LdxImmW:
                    x = i.K;
                    break;
                case (ushort)Op.LdxMemW:
                    x = m[(int)i.K];
                    break;
                case (ushort)Op.LdxLenW:
                    x = (uint)input.Length;
                    break;
                case (ushort)Op.LdxMshB:
                    if (TAbs.Enabled && (ulong)i.K + 1 > len)
                    {
                        err = InvalidLoad;
                        goto Fail;
                    }
                    x = 4 * (uint)(Unsafe.Add(ref start, (nint)i.K) & 0xf);
                    break;
                case (ushort)Op.St:
                    m[(int)i.K] = a;
                    break;
                case (ushort)Op.Stx:
                    m[(int)i.K] = x;
                    break;
                case (ushort)Op.AluAddK:
                    a += i.K;
                    break;
                case (ushort)Op.AluAddX:
                    a += x;
                    break;
                case (ushort)Op.AluSubK:
                    a -= i.K;
                    break;
                case (ushort)Op.AluSubX:
                    a -= x;
                    break;
                case (ushort)Op.AluMulK:
                    a *= i.K;
                    break;
                case (ushort)Op.AluMulX:
                    a *= x;
                    break;
                case (ushort)Op.AluDivK:
                    // Compile rejects K == 0.
                    a /= i.K;
                    break;
                case (ushort)Op.AluDivX:
                    if (x == 0)
                    {
                        err = DivisionByZero;
                        goto Fail;
                    }
                    a /= x;
                    break;
                case (ushort)Op.AluOrK:
                    a |= i.K;
                    break;
                case (ushort)Op.AluOrX:
                    a |= x;
                    break;
                case (ushort)Op.AluAndK:
                    a &= i.K;
                    break;
                case (ushort)Op.AluAndX:
                    a &= x;
                    break;
                // Go shifts by 32 or more yield 0; C# masks the count to 5 bits.
                case (ushort)Op.AluLshK:
                    a = i.K < 32 ? a << (int)i.K : 0;
                    break;
                case (ushort)Op.AluLshX:
                    a = x < 32 ? a << (int)x : 0;
                    break;
                case (ushort)Op.AluRshK:
                    a = i.K < 32 ? a >> (int)i.K : 0;
                    break;
                case (ushort)Op.AluRshX:
                    a = x < 32 ? a >> (int)x : 0;
                    break;
                case (ushort)Op.AluNeg:
                    a = (uint)-(int)a;
                    break;
                case (ushort)Op.AluModK:
                    a %= i.K;
                    break;
                case (ushort)Op.AluModX:
                    if (x == 0)
                    {
                        err = DivisionByZero;
                        goto Fail;
                    }
                    a %= x;
                    break;
                case (ushort)Op.AluXorK:
                    a ^= i.K;
                    break;
                case (ushort)Op.AluXorX:
                    a ^= x;
                    break;
                case (ushort)Op.MiscTax:
                    x = a;
                    break;
                case (ushort)Op.MiscTxa:
                    a = x;
                    break;
                default:
                    err = InvalidOpcode;
                    goto Fail;
            }
            pc++;
        }
        err = InvalidEndOfProgram;
    Fail:
        result = 0;
        errPC = pc;
        return err;
    }
}
