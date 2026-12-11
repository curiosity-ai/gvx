// Port of pkg/sentry/platform/whpx/stubgen_x86.go: the ring-0 code that runs
// inside an amd64 partition. SYSCALL enters Entry through MSR_LSTAR, spills
// the registers into the CommPage through GS, writes ExitSyscall, and halts.
// Exceptions enter through the IDT stubs and reach Common. The Sentry resumes
// the processor at Reload.

using System.Buffers.Binary;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;

namespace Gvx.Sentry.Platform.Whpx;

public static partial class Whpx
{
    // Segment selectors of the guest GDT, in the Linux x86-64 layout.
    internal const ushort X64SelKernelCS32 = 0x08;
    internal const ushort X64SelKernelCS = HV.SelKernelCS;
    internal const ushort X64SelKernelSS = HV.SelKernelSS;
    internal const ushort X64SelUserCS32 = HV.SelUserCS32;
    internal const ushort X64SelUserSS = HV.SelUserSS;
    internal const ushort X64SelUserCS = HV.SelUserCS64;
    internal const ushort X64StarUserBase = X64SelUserCS32;
    internal const ushort X64SelTR = 0x38;
    internal const ushort X64GDTLimit = 0x37;
    internal const int X64IDTVectors = 32;
    internal const ushort X64IDTLimit = X64IDTVectors * 16 - 1;
    internal const ulong X64SfMask = 0x47700;

    // Offsets inside the stub code and system pages.
    internal const int X64CodeOffEntry = 0x000;
    internal const int X64CodeOffExcStubs = 0x600;
    internal const int X64CodeOffCommon = 0x800;
    internal const int X64ExcStubSize = 16;
    internal const int X64SysOffGDT = 0x000;
    internal const int X64SysOffIDT = 0x100;
    internal const ulong X64DescAttrCode64 = HV.DescKernelCode64;
    internal const ulong X64DescAttrCode32 = 0x00CF9B000000FFFF;
    internal const ulong X64DescAttrData = HV.DescKernelData;
    internal const ulong X64DescAttrUCode32 = HV.DescUserCode32;
    internal const ulong X64DescAttrUData = HV.DescUserData;
    internal const ulong X64DescAttrUCode64 = HV.DescUserCode64;

    /// <summary>The general registers that CommPage.Regs spills, as hardware numbers; RSP has its own slot.</summary>
    internal static ReadOnlySpan<int> X64Regs => [0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    /// <summary>Generates the stub pages without FSGSBASE instructions (buildX64Stubs).</summary>
    internal static Exception? BuildX64Stubs(ulong kernelBase, out X64Stubs? s) => BuildX64StubsWithOptions(kernelBase, false, out s);

    /// <summary>
    /// Generates the stub pages for a kernel region at kernelBase
    /// (buildX64StubsWithOptions). Reload starts right after HltSyscall, and
    /// HltException is followed by a JMP back to Reload.
    /// </summary>
    internal static Exception? BuildX64StubsWithOptions(ulong kernelBase, bool useFSGSBase, out X64Stubs? stubs)
    {
        stubs = null;
        KernelLayout layout = new(kernelBase);
        X64Stubs s = new()
        {
            Code = new byte[PageSize],
            Sys = new byte[PageSize],
            Entry = X64CodeOffEntry,
            Common = X64CodeOffCommon,
            ExcStubs = X64CodeOffExcStubs,
        };

        // Syscall entry.
        X86Asm a = new();
        a.Swapgs();
        a.MovGSFromReg(CommOffSP, 4);
        a.MovRegFromGS(4, CommOffRegs + 4 * 8);
        foreach (int r in X64Regs)
        {
            a.MovGSFromReg(CommOffRegs + r * 8, r);
        }
        if (useFSGSBase)
        {
            a.RdfsbaseRAX();
            a.MovGSFromReg(CommOffTLS, 0);
            a.Swapgs();
            a.RdgsbaseRAX();
            a.Swapgs();
            a.MovGSFromReg(CommOffGSBase, 0);
        }
        a.MovGSImm32(CommOffExitReason, (uint)ExitReason.ExitSyscall);
        s.HltSyscall = X64CodeOffEntry + a.Pos;
        a.Hlt();
        if (a.Finish(out byte[]? entry) is { } err)
        {
            return new Exception("whpx: assemble syscall entry: " + err.Message, err);
        }
        if (X64CodeOffEntry + entry!.Length > X64CodeOffExcStubs)
        {
            return new Exception($"whpx: syscall entry is {entry.Length} bytes and overlaps the exception stubs");
        }
        entry.CopyTo(s.Code.AsSpan(X64CodeOffEntry));
        s.EntryEnd = X64CodeOffEntry + entry.Length;
        s.Reload = s.EntryEnd;

        // Reload path.
        a = new X86Asm();
        a.TestGSImm32(CommOffFlags, FlagReloadRoot);
        a.Jcc32(X86Asm.CondZ, "noroot");
        a.MovRegFromGS(0, CommOffRoot);
        a.MovCR3FromRAX();
        a.Label("noroot");
        if (useFSGSBase)
        {
            a.TestGSImm32(CommOffFlags, FlagLoadFSBase);
            a.Jcc32(X86Asm.CondZ, "nofsbase");
            a.MovRegFromGS(0, CommOffTLS);
            a.WrfsbaseRAX();
            a.Label("nofsbase");
            a.TestGSImm32(CommOffFlags, FlagLoadGSBase);
            a.Jcc32(X86Asm.CondZ, "nogsbase");
            a.MovRegFromGS(0, CommOffGSBase);
            a.Swapgs();
            a.WrgsbaseRAX();
            a.Swapgs();
            a.Label("nogsbase");
        }
        a.TestGSImm32(CommOffFlags, FlagFullRestore);
        a.Jcc32(X86Asm.CondNZ, "iret");
        foreach (int r in X64Regs)
        {
            a.MovRegFromGS(r, CommOffRegs + r * 8);
        }
        a.MovRegFromGS(4, CommOffSP);
        a.Swapgs();
        a.Sysretq();
        a.Label("iret");
        a.MovRegFromGS(4, CommOffRegs + 4 * 8);
        a.PushGS(CommOffSS);
        a.PushGS(CommOffSP);
        a.PushGS(CommOffPstate);
        a.PushGS(CommOffCS);
        a.PushGS(CommOffPC);
        foreach (int r in X64Regs)
        {
            a.MovRegFromGS(r, CommOffRegs + r * 8);
        }
        a.Swapgs();
        a.Iretq();
        if (a.Finish(out byte[]? reload) is { } rerr)
        {
            return new Exception("whpx: assemble reload path: " + rerr.Message, rerr);
        }
        if (s.Reload + reload!.Length > X64CodeOffExcStubs)
        {
            return new Exception(
                $"whpx: reload path ends at 0x{s.Reload + reload.Length:x} and overlaps the exception stubs at 0x{X64CodeOffExcStubs:x}");
        }
        reload.CopyTo(s.Code.AsSpan(s.Reload));
        s.ReloadEnd = s.Reload + reload.Length;

        for (int v = 0; v < X64IDTVectors; v++)
        {
            X86Asm stub = new();
            if (!HV.VectorHasErrorCode(v))
            {
                stub.PushImm8(0);
            }
            stub.PushImm8((byte)v);
            int off = X64CodeOffExcStubs + v * X64ExcStubSize;
            int rel = X64CodeOffCommon - (off + stub.Pos + 5);
            stub.JmpRel32(rel);
            if (stub.Finish(out byte[]? code) is { } serr)
            {
                return new Exception($"whpx: assemble exception stub {v}: {serr.Message}", serr);
            }
            if (code!.Length > X64ExcStubSize)
            {
                return new Exception($"whpx: exception stub {v} is {code.Length} bytes");
            }
            code.CopyTo(s.Code.AsSpan(off));
            for (int i = off + code.Length; i < off + X64ExcStubSize; i++)
            {
                s.Code[i] = 0xCC;
            }
        }

        // Common exception path.
        a = new X86Asm();
        a.TestRSPByte(24, 3);
        a.Jcc32(X86Asm.CondZ, "spill");
        a.Swapgs();
        a.Label("spill");
        foreach (int r in X64Regs)
        {
            a.MovGSFromReg(CommOffRegs + r * 8, r);
        }
        foreach (int off in (ReadOnlySpan<int>)[CommOffVector, CommOffFaultCode, CommOffPC, CommOffCS, CommOffPstate, CommOffSP, CommOffSS])
        {
            a.PopRAX();
            a.MovGSFromReg(off, 0);
        }
        a.MovRAXFromCR2();
        a.MovGSFromReg(CommOffFaultAddr, 0);
        a.TestGSImm32(CommOffCS, 3);
        a.Jcc32(X86Asm.CondZ, "kernel");
        if (useFSGSBase)
        {
            a.RdfsbaseRAX();
            a.MovGSFromReg(CommOffTLS, 0);
            a.Swapgs();
            a.RdgsbaseRAX();
            a.Swapgs();
            a.MovGSFromReg(CommOffGSBase, 0);
        }
        a.MovGSImm32(CommOffExitReason, (uint)ExitReason.ExitException);
        s.HltException = X64CodeOffCommon + a.Pos;
        a.Hlt();
        s.ExcJump = X64CodeOffCommon + a.Pos;
        a.JmpRel32(s.Reload - (s.ExcJump + 5));
        s.ExcJumpEnd = X64CodeOffCommon + a.Pos;
        a.Label("kernel");
        a.MovGSImm32(CommOffExitReason, (uint)ExitReason.ExitKernelFault);
        s.HltKernel = X64CodeOffCommon + a.Pos;
        a.Hlt();
        if (a.Finish(out byte[]? common) is { } cerr)
        {
            return new Exception("whpx: assemble common exception path: " + cerr.Message, cerr);
        }
        if (X64CodeOffCommon + common!.Length + 2 > PageSize)
        {
            return new Exception($"whpx: common exception path is {common.Length} bytes and overflows the page");
        }
        common.CopyTo(s.Code.AsSpan(X64CodeOffCommon));
        s.CommonEnd = X64CodeOffCommon + common.Length;
        // Two consecutive HLT instructions for the startup auto-advance probe.
        s.ProbeHalt = s.CommonEnd;
        s.Code[s.ProbeHalt] = 0xF4;
        s.Code[s.ProbeHalt + 1] = 0xF4;

        Span<byte> gdt = s.Sys.AsSpan(X64SysOffGDT);
        ReadOnlySpan<ulong> descs =
        [
            0, X64DescAttrCode32, X64DescAttrCode64, X64DescAttrData, X64DescAttrUCode32, X64DescAttrUData, X64DescAttrUCode64,
        ];
        for (int i = 0; i < descs.Length; i++)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(gdt[(i * 8)..], descs[i]);
        }

        // IDT: interrupt gates with DPL 0, so INT n from user mode raises #GP.
        Span<byte> idt = s.Sys.AsSpan(X64SysOffIDT);
        for (int v = 0; v < X64IDTVectors; v++)
        {
            ulong target = layout.Code() + (ulong)(X64CodeOffExcStubs + v * X64ExcStubSize);
            HV.IDTGate(target, 0, idt.Slice(v * 16, 16));
        }
        stubs = s;
        return null;
    }

    /// <summary>Writes the TSS of one virtual processor into its CommPage (x64InitTSS).</summary>
    internal static void X64InitTSS(CommPage page, ulong commVA) => HV.FillTSS(page.TSS, commVA + CommStackTop);
}

/// <summary>The generated amd64 guest code and tables (x64Stubs).</summary>
internal sealed class X64Stubs
{
    internal byte[] Code = [];
    internal byte[] Sys = [];

    internal int Entry;
    internal int EntryEnd;
    internal int Reload;
    internal int ReloadEnd;
    internal int Common;
    internal int CommonEnd;
    internal int ExcStubs;
    internal int ExcJump;
    internal int ExcJumpEnd;
    internal int ProbeHalt;
    internal int HltSyscall;
    internal int HltException;
    internal int HltKernel;
}

/// <summary>Assembles the instruction subset that the stubs use (x86Asm).</summary>
internal sealed class X86Asm
{
    internal const byte CondZ = 0x4;
    internal const byte CondNZ = 0x5;

    private readonly List<byte> _buf = [];
    private readonly Dictionary<string, int> _labels = new(StringComparer.Ordinal);
    private readonly List<(int At, string Label)> _fixups = [];

    internal int Pos => _buf.Count;

    private void Emit(params ReadOnlySpan<byte> b) => _buf.AddRange(b);

    private void Emit32(uint v)
    {
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(b, v);
        _buf.AddRange(b);
    }

    internal void Label(string name) => _labels[name] = _buf.Count;

    /// <summary>MOV [gs:disp], r64.</summary>
    internal void MovGSFromReg(int disp, int reg) => HV.AppendMovToGS(_buf, reg, (uint)disp);

    /// <summary>MOV r64, [gs:disp].</summary>
    internal void MovRegFromGS(int reg, int disp) => HV.AppendMovFromGS(_buf, reg, (uint)disp);

    /// <summary>MOV DWORD [gs:disp], imm32.</summary>
    internal void MovGSImm32(int disp, uint imm)
    {
        Emit(0x65, 0xC7);
        HV.AppendGSOperand(_buf, 0, (uint)disp);
        Emit32(imm);
    }

    /// <summary>TEST DWORD [gs:disp], imm32.</summary>
    internal void TestGSImm32(int disp, uint imm)
    {
        Emit(0x65, 0xF7);
        HV.AppendGSOperand(_buf, 0, (uint)disp);
        Emit32(imm);
    }

    /// <summary>PUSH QWORD [gs:disp].</summary>
    internal void PushGS(int disp) => HV.AppendPushGS(_buf, (uint)disp);

    /// <summary>TEST BYTE [rsp+disp8], imm8.</summary>
    internal void TestRSPByte(sbyte disp, byte imm) => Emit(0xF6, 0x44, 0x24, (byte)disp, imm);

    internal void PushImm8(byte v) => Emit(0x6A, v);

    internal void PopRAX() => Emit(0x58);

    internal void Hlt() => HV.AppendHlt(_buf);

    internal void Swapgs() => HV.AppendSwapgs(_buf);

    internal void Sysretq() => Emit(0x48, 0x0F, 0x07);

    internal void Iretq() => HV.AppendIretq(_buf);

    internal void MovCR3FromRAX() => Emit(0x0F, 0x22, 0xD8);

    internal void MovRAXFromCR2() => Emit(0x0F, 0x20, 0xD0);

    internal void RdfsbaseRAX() => Emit(0xF3, 0x48, 0x0F, 0xAE, 0xC0);

    internal void RdgsbaseRAX() => Emit(0xF3, 0x48, 0x0F, 0xAE, 0xC8);

    internal void WrfsbaseRAX() => Emit(0xF3, 0x48, 0x0F, 0xAE, 0xD0);

    internal void WrgsbaseRAX() => Emit(0xF3, 0x48, 0x0F, 0xAE, 0xD8);

    internal void JmpRel32(int rel)
    {
        Emit(0xE9);
        Emit32((uint)rel);
    }

    /// <summary>A conditional jump with a 32-bit displacement to a label.</summary>
    internal void Jcc32(byte cond, string label)
    {
        Emit(0x0F, (byte)(0x80 | cond));
        _fixups.Add((_buf.Count, label));
        Emit32(0);
    }

    /// <summary>Resolves the jumps and returns the code.</summary>
    internal Exception? Finish(out byte[]? code)
    {
        byte[] buf = [.. _buf];
        foreach ((int at, string label) in _fixups)
        {
            if (!_labels.TryGetValue(label, out int target))
            {
                code = null;
                return new Exception($"undefined label {Gvx.GoText.Quote(label)}");
            }
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(at), (uint)(target - (at + 4)));
        }
        code = buf;
        return null;
    }
}
