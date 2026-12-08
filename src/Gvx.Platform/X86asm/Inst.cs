// Port of golang.org/x/arch/x86/x86asm/inst.go (v0.32.0): the decoded
// instruction and its arguments. Go stores arguments as an interface of
// Reg, Mem, Imm, and Rel; the port stores a tagged 16-byte struct, so a
// decode never allocates. X86asm.Tables.g.cs holds the Op and Reg enums.

using System.Runtime.CompilerServices;

namespace Gvx.X86asm;

/// <summary>Prefix values (Go: x86asm.Prefix constants). The low 8 bits are the prefix byte.</summary>
public static class PrefixBits
{
    /// <summary>The prefix is implied by the instruction text.</summary>
    public const ushort Implicit = 0x8000;

    /// <summary>The prefix is ignored: irrelevant or overridden by a later prefix.</summary>
    public const ushort Ignored = 0x4000;

    /// <summary>The prefix makes the whole instruction invalid (bad LOCK).</summary>
    public const ushort Invalid = 0x2000;

    public const ushort ES = 0x26;
    public const ushort CS = 0x2E;
    public const ushort SS = 0x36;
    public const ushort DS = 0x3E;
    public const ushort FS = 0x64;
    public const ushort GS = 0x65;

    /// <summary>Predict not taken (conditional branch only).</summary>
    public const ushort PN = 0x12E;

    /// <summary>Predict taken (conditional branch only).</summary>
    public const ushort PT = 0x13E;

    public const ushort DataSize = 0x66;
    public const ushort Data16 = 0x166;
    public const ushort Data32 = 0x266;
    public const ushort AddrSize = 0x67;
    public const ushort Addr16 = 0x167;
    public const ushort Addr32 = 0x267;

    public const ushort LOCK = 0xF0;
    public const ushort REPN = 0xF2;
    public const ushort XACQUIRE = 0x1F2;
    public const ushort BND = 0x2F2;
    public const ushort REP = 0xF3;
    public const ushort XRELEASE = 0x1F3;

    public const ushort REX = 0x40;
    public const ushort REXW = 0x08;
    public const ushort REXR = 0x04;
    public const ushort REXX = 0x02;
    public const ushort REXB = 0x01;
    public const ushort VEX2Bytes = 0xC5;
    public const ushort VEX3Bytes = 0xC4;
    public const ushort EVEX = 0x62;

    /// <summary>Reports whether p is a REX prefix byte.</summary>
    public static bool IsREX(ushort p) => (p & 0xF0) == REX;

    /// <summary>Reports whether p is a VEX prefix byte.</summary>
    public static bool IsVEX(ushort p) => (p & 0xFF) == VEX2Bytes || (p & 0xFF) == VEX3Bytes;

    /// <summary>Reports whether p is an EVEX prefix byte.</summary>
    public static bool IsEVEX(ushort p) => (p & 0xFF) == EVEX;
}

/// <summary>The prefixes of an instruction in encoding order; the first zero ends them (Go: x86asm.Prefixes).</summary>
[InlineArray(14)]
public struct Prefixes
{
    private ushort _e0;
}

/// <summary>The kind of an instruction argument.</summary>
public enum ArgKind : byte
{
    /// <summary>No argument (Go: nil).</summary>
    None,

    /// <summary>A register (Go: x86asm.Reg).</summary>
    Reg,

    /// <summary>A memory reference (Go: x86asm.Mem).</summary>
    Mem,

    /// <summary>An integer constant (Go: x86asm.Imm).</summary>
    Imm,

    /// <summary>An offset relative to the instruction pointer (Go: x86asm.Rel).</summary>
    Rel,
}

/// <summary>A memory reference Segment:[Base+Scale*Index+Disp] (Go: x86asm.Mem).</summary>
public record struct Mem(Reg Segment, Reg Base, byte Scale, Reg Index, long Disp);

/// <summary>One instruction argument (Go: x86asm.Arg).</summary>
public struct Arg : IEquatable<Arg>
{
    /// <summary>The kind of the argument.</summary>
    public ArgKind Kind;

    // The register of a Reg, or the segment of a Mem.
    private Reg _a;
    private Reg _base;
    private byte _scale;
    private Reg _index;

    // The displacement of a Mem, or the value of an Imm or Rel.
    private long _value;

    /// <summary>A register argument.</summary>
    public static Arg FromReg(Reg r) => new() { Kind = ArgKind.Reg, _a = r };

    /// <summary>A memory argument.</summary>
    public static Arg FromMem(in Mem m) => new() { Kind = ArgKind.Mem, _a = m.Segment, _base = m.Base, _scale = m.Scale, _index = m.Index, _value = m.Disp };

    /// <summary>An immediate argument.</summary>
    public static Arg FromImm(long v) => new() { Kind = ArgKind.Imm, _value = v };

    /// <summary>A relative argument.</summary>
    public static Arg FromRel(int v) => new() { Kind = ArgKind.Rel, _value = v };

    /// <summary>Whether the argument is absent.</summary>
    public readonly bool IsNone => Kind == ArgKind.None;

    /// <summary>The register; valid when <see cref="Kind"/> is Reg.</summary>
    public readonly Reg Reg => _a;

    /// <summary>The memory reference; valid when <see cref="Kind"/> is Mem.</summary>
    public readonly Mem Mem => new(_a, _base, _scale, _index, _value);

    /// <summary>The immediate value; valid when <see cref="Kind"/> is Imm.</summary>
    public readonly long Imm => _value;

    /// <summary>The relative offset; valid when <see cref="Kind"/> is Rel.</summary>
    public readonly int Rel => (int)_value;

    /// <summary>Reports whether the argument is the register r (Go: arg == r).</summary>
    public readonly bool IsReg(Reg r) => Kind == ArgKind.Reg && _a == r;

    /// <summary>Reports whether the argument is a register (Go: isReg).</summary>
    public readonly bool IsAnyReg => Kind == ArgKind.Reg;

    /// <summary>Reports whether the argument is a memory reference (Go: isMem).</summary>
    public readonly bool IsMem => Kind == ArgKind.Mem;

    /// <summary>Reports whether the argument is an immediate (Go: isImm).</summary>
    public readonly bool IsImm => Kind == ArgKind.Imm;

    /// <inheritdoc/>
    public readonly bool Equals(Arg other) =>
        Kind == other.Kind && _a == other._a && _base == other._base && _scale == other._scale && _index == other._index && _value == other._value;

    /// <inheritdoc/>
    public override readonly bool Equals(object? obj) => obj is Arg a && Equals(a);

    /// <inheritdoc/>
    public override readonly int GetHashCode() => HashCode.Combine(Kind, _a, _base, _scale, _index, _value);

    public static bool operator ==(Arg a, Arg b) => a.Equals(b);

    public static bool operator !=(Arg a, Arg b) => !a.Equals(b);
}

/// <summary>The arguments of an instruction in Intel order (Go: x86asm.Args).</summary>
[InlineArray(6)]
public struct Args
{
    private Arg _e0;
}

/// <summary>A single decoded instruction (Go: x86asm.Inst).</summary>
public struct Inst
{
    /// <summary>The prefixes applied to the instruction.</summary>
    public Prefixes Prefix;

    /// <summary>The opcode mnemonic.</summary>
    public Op Op;

    /// <summary>The encoded opcode bits, left aligned (the first byte is Opcode >> 24).</summary>
    public uint Opcode;

    /// <summary>The arguments, in Intel order.</summary>
    public Args Args;

    /// <summary>The processor mode in bits: 16, 32, or 64.</summary>
    public int Mode;

    /// <summary>The address size in bits.</summary>
    public int AddrSize;

    /// <summary>The operand size in bits.</summary>
    public int DataSize;

    /// <summary>The size of the memory argument in bytes.</summary>
    public int MemBytes;

    /// <summary>The length of the encoded instruction in bytes.</summary>
    public int Len;

    /// <summary>The length of the PC-relative address in the encoding.</summary>
    public int PCRel;

    /// <summary>The index of the PC-relative address in the encoding.</summary>
    public int PCRelOff;

    /// <summary>EVEX broadcast.</summary>
    public bool Broadcast;

    /// <summary>EVEX zeroing.</summary>
    public bool Zeroing;

    /// <summary>Suppress all exceptions.</summary>
    public bool SAE;

    /// <summary>Rounding control (0 to 3), valid only when SAE is set.</summary>
    public sbyte Rounding;
}

/// <summary>Register helpers of inst.go.</summary>
public static class Regs
{
    /// <summary>The size in bytes of a general purpose register, or 0 (Go: regBytes).</summary>
    public static int RegBytes(in Arg a)
    {
        if (a.Kind != ArgKind.Reg)
        {
            return 0;
        }
        Reg r = a.Reg;
        if (r >= Reg.AL && r <= Reg.R15B)
        {
            return 1;
        }
        if (r >= Reg.AX && r <= Reg.R15W)
        {
            return 2;
        }
        if (r >= Reg.EAX && r <= Reg.R15L)
        {
            return 4;
        }
        if (r >= Reg.RAX && r <= Reg.R15)
        {
            return 8;
        }
        return 0;
    }

    /// <summary>Reports whether a is a segment register (Go: isSegReg).</summary>
    public static bool IsSegReg(in Arg a) => a.Kind == ArgKind.Reg && a.Reg >= Reg.ES && a.Reg <= Reg.GS;
}
