// Port of pkg/sentry/platform/whpx/segments_x86.go, stubgen_a64.go,
// exitctx.go, and fault.go: segment register values, the arm64 stub page,
// exit-context decoding, and the classification of stub exits.

using System.Buffers.Binary;
using System.Globalization;
using Gvx.Abi;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;
using L = Gvx.Abi.Linux;

namespace Gvx.Sentry.Platform.Whpx;

public static partial class Whpx
{
    // Attribute words of WHV_X64_SEGMENT_REGISTER.
    internal const ushort X64AttrKernelCS64 = 0xA09B;
    internal const ushort X64AttrKernelSS = 0xC093;
    internal const ushort X64AttrUserCS64 = 0xA0FB;
    internal const ushort X64AttrUserCS32 = 0xC0FB;
    internal const ushort X64AttrUserData = 0xC0F3;
    internal const ushort X64AttrTSS = 0x008B;
    internal const uint X64SegLimit = 0xFFFFFFFF;

    internal static SegmentValue X64KernelCSValue() => new(0, X64SegLimit, X64SelKernelCS, X64AttrKernelCS64);

    internal static SegmentValue X64KernelSSValue() => new(0, X64SegLimit, X64SelKernelSS, X64AttrKernelSS);

    /// <summary>The code segment of a user selector; false for a selector outside the guest GDT.</summary>
    internal static bool X64UserCSValue(ushort sel, out SegmentValue v)
    {
        switch (sel)
        {
            case X64SelUserCS:
                v = new SegmentValue(0, X64SegLimit, sel, X64AttrUserCS64);
                return true;
            case X64SelUserCS32:
                v = new SegmentValue(0, X64SegLimit, sel, X64AttrUserCS32);
                return true;
        }
        v = default;
        return false;
    }

    /// <summary>A data segment with the given base. A null selector gives an unusable segment.</summary>
    internal static bool X64UserDataValue(ushort sel, ulong @base, out SegmentValue v)
    {
        switch (sel)
        {
            case 0:
                v = new SegmentValue(@base, X64SegLimit, 0, 0);
                return true;
            case X64SelUserSS:
                v = new SegmentValue(@base, X64SegLimit, sel, X64AttrUserData);
                return true;
        }
        v = default;
        return false;
    }

    /// <summary>The RFLAGS bits that the Sentry may set for user code.</summary>
    internal const ulong X64UserFlagsMask = 0x1 | 0x4 | 0x10 | 0x40 | 0x80 | 0x100 | 0x400 | 0x800 | 0x10000 | 0x40000;

    /// <summary>The RFLAGS value for a return to user mode: user bits plus IF and bit 1.</summary>
    internal static ulong X64UserFlags(ulong rflags) => (rflags & X64UserFlagsMask) | 0x202;

    /// <summary>Whether addr is a canonical lower-half instruction pointer.</summary>
    internal static bool X64UserRIPValid(ulong addr) => addr < MaxUserAddrX64;

    // arm64 vector table slots.
    internal const int A64SlotCurSP0Sync = 0;
    internal const int A64SlotCurSPxSync = HV.SlotCurrentSPxSync;
    internal const int A64SlotLowA64Sync = HV.SlotLowerSync;
    internal const int A64SlotLowA64IRQ = HV.SlotLowerIRQ;
    internal const int A64SlotLowA64FIQ = 10;
    internal const int A64SlotLowA64SErr = HV.SlotLowerSError;
    internal const int A64SlotLowA32Sync = 12;
    internal const int A64VectorSlots = HV.VectorSlots;
    internal const int A64VectorSlotSize = HV.VectorSlotSize;
    internal const int A64CodeOffVectors = 0x000;
    internal const int A64CodeOffCommon = HV.VectorCommonOffset;
    internal const ulong A64PstateKernel = HV.PstateEL1h;
    internal const ulong A64PstateModeMask = 0x1F;
    internal const ulong A64PstateUserMask = 0xF0000000;

    // MAIR_EL1 and SCTLR_EL1 values.
    internal const ulong A64MairNormal = HV.MAIRNormalWB;
    internal const ulong A64MairNormalNC = 0x44;
    internal const ulong A64MairDevice = 0x00;
    internal const ulong A64Mair = A64MairNormal | (A64MairNormalNC << 8) | (A64MairDevice << 16);
    internal const ulong A64SctlrM = 1 << 0;
    internal const ulong A64SctlrC = 1 << 2;
    internal const ulong A64SctlrI = 1 << 12;
    internal const ulong A64SctlrDZE = 1 << 14;
    internal const ulong A64SctlrUCT = 1 << 15;
    internal const ulong A64SctlrUCI = 1 << 26;
    internal const ulong A64SctlrSet = HV.SCTLREL1Set;
    internal const ulong A64CpacrNoTrap = HV.CPACRNoTrap;
    internal const ulong A64CntkctlEL0 = HV.CNTKCTLEL0;

    /// <summary>48-bit translation, 4 KiB granules, IPS 1, and TBI0 (a64TCR).</summary>
    internal static readonly ulong A64TCR = HV.TCR(1);

    internal static ulong A64TCRForBits(uint gpaBits) => gpaBits > 36 ? HV.TCR(2) : A64TCR;

    /// <summary>Generates the arm64 stub code page (buildA64Stubs).</summary>
    internal static A64Stubs BuildA64Stubs()
    {
        byte[] page = HV.BuildA64VectorPage(new Hvcommon.A64StubOptions
        {
            ExitLoadAddress = KernelBaseA64 + KernelSysOff,
            WriteExitReason = true,
            OffExitReason = CommOffExitReason,
            ExitException = (ushort)ExitReason.ExitException,
            ReloadTTBR0 = true,
            OffRoot = CommOffRoot,
            OffFlags = CommOffFlags,
        }, out int exitOff, out int reloadOff, out int reloadEnd);
        return new A64Stubs(page, A64CodeOffVectors, A64CodeOffCommon, exitOff, reloadOff, reloadEnd);
    }

    // Sizes of WHV_RUN_VP_EXIT_CONTEXT.
    internal const uint ExitCtxSizeX64 = 224;
    internal const uint ExitCtxSizeA64 = 272;
    internal const int ExitCtxBufSize = 288;

    // Offsets inside the x64 exit context.
    internal const int X64ExitOffReason = 0;
    internal const int X64ExitOffExecState = 8;
    internal const int X64ExitOffRip = 32;
    internal const int X64ExitOffRflags = 40;
    internal const int X64ExitOffMemInfo = 68;
    internal const int X64ExitOffMemGpa = 72;
    internal const int X64ExitOffMemGva = 80;

    // Offsets inside the arm64 exit context.
    internal const int A64ExitOffReason = 0;
    internal const int A64ExitOffHdrInsnLen = 20;
    internal const int A64ExitOffHdrAccess = 21;
    internal const int A64ExitOffHdrState = 22;
    internal const int A64ExitOffHdrPc = 24;
    internal const int A64ExitOffHdrCpsr = 32;
    internal const int A64ExitOffMemInfo = 45;
    internal const int A64ExitOffMemGva = 56;
    internal const int A64ExitOffMemGpa = 64;
    internal const int A64ExitOffMemSyndrom = 72;

    internal static Exception? DecodeExitX64(ReadOnlySpan<byte> buf, out ExitInfo e)
    {
        e = default;
        if (buf.Length < ExitCtxSizeX64)
        {
            return new Exception($"whpx: x64 exit context is {buf.Length} bytes, want {ExitCtxSizeX64}");
        }
        e.Reason = BinaryPrimitives.ReadUInt32LittleEndian(buf[X64ExitOffReason..]);
        e.PC = BinaryPrimitives.ReadUInt64LittleEndian(buf[X64ExitOffRip..]);
        e.Cpl = (byte)(BinaryPrimitives.ReadUInt16LittleEndian(buf[X64ExitOffExecState..]) & 3);
        switch (e.Reason)
        {
            case X64ExitHalt:
                e.Kind = ExitKind.Stub;
                break;
            case X64ExitCanceled:
                e.Kind = ExitKind.Canceled;
                break;
            case X64ExitMemoryAccess:
                e.Kind = ExitKind.Memory;
                uint info = BinaryPrimitives.ReadUInt32LittleEndian(buf[X64ExitOffMemInfo..]);
                e.Gpa = BinaryPrimitives.ReadUInt64LittleEndian(buf[X64ExitOffMemGpa..]);
                e.Gva = BinaryPrimitives.ReadUInt64LittleEndian(buf[X64ExitOffMemGva..]);
                e.Write = (info & 3) == 1;
                e.Execute = (info & 3) == 2;
                e.GpaUnmapped = (info & (1 << 2)) != 0;
                e.GvaValid = (info & (1 << 3)) != 0;
                break;
            default:
                e.Kind = ExitKind.Fatal;
                break;
        }
        return null;
    }

    internal static Exception? DecodeExitA64(ReadOnlySpan<byte> buf, out ExitInfo e)
    {
        e = default;
        if (buf.Length < ExitCtxSizeA64)
        {
            return new Exception($"whpx: arm64 exit context is {buf.Length} bytes, want {ExitCtxSizeA64}");
        }
        e.Reason = BinaryPrimitives.ReadUInt32LittleEndian(buf[A64ExitOffReason..]);
        switch (e.Reason)
        {
            case A64ExitCanceled:
                e.Kind = ExitKind.Canceled;
                break;
            case A64ExitUnmappedGpa or A64ExitGpaIntercept:
                e.Kind = ExitKind.Memory;
                e.PC = BinaryPrimitives.ReadUInt64LittleEndian(buf[A64ExitOffHdrPc..]);
                e.Cpsr = BinaryPrimitives.ReadUInt64LittleEndian(buf[A64ExitOffHdrCpsr..]);
                e.Gva = BinaryPrimitives.ReadUInt64LittleEndian(buf[A64ExitOffMemGva..]);
                e.Gpa = BinaryPrimitives.ReadUInt64LittleEndian(buf[A64ExitOffMemGpa..]);
                e.GvaValid = (buf[A64ExitOffMemInfo] & 1) != 0;
                e.GpaUnmapped = e.Reason == A64ExitUnmappedGpa;
                switch (buf[A64ExitOffHdrAccess])
                {
                    case 1:
                        e.Write = true;
                        break;
                    case 2:
                        e.Execute = true;
                        break;
                }
                break;
            default:
                e.Kind = ExitKind.Fatal;
                e.PC = BinaryPrimitives.ReadUInt64LittleEndian(buf[A64ExitOffHdrPc..]);
                break;
        }
        return null;
    }

    /// <summary>Maps an exception of the amd64 stub to a signal (classifyX86).</summary>
    internal static Exception? ClassifyX86(ulong vector, ulong errCode, ulong cr2, ulong rip, out Trap t)
    {
        SignalInfo sig;
        AccessType at;
        bool hasAddr;
        ulong addr;
        try
        {
            sig = HV.ClassifyX86Exception(vector, errCode, cr2, rip, out at, out hasAddr, out addr);
        }
        catch (InvalidOperationException e)
        {
            t = default;
            return new Exception("whpx: " + e.Message, e);
        }
        t = new Trap(TrapKind.Signal, sig.Signo, sig.Code, addr, at, hasAddr);
        return null;
    }

    /// <summary>Maps an exception of the arm64 stub to a system call, a signal, or a skip (classifyA64).</summary>
    internal static Exception? ClassifyA64(ulong slot, ulong esr, ulong far, ulong pc, ulong sp, out Trap t)
    {
        if (slot != A64SlotLowA64Sync)
        {
            if (slot == A64SlotLowA64SErr)
            {
                t = new Trap(TrapKind.Signal, (int)L.SIGBUS, HV.BusAdrErr, pc, default, true);
                return null;
            }
            t = default;
            return new Exception(string.Create(CultureInfo.InvariantCulture,
                $"whpx: unexpected arm64 exception vector slot {slot}, esr 0x{esr:x}, pc 0x{pc:x}"));
        }
        switch (HV.DecodeA64SyncException(esr, far, pc, sp, out SignalInfo? sig, out AccessType at))
        {
            case Hvcommon.A64ExitKind.A64ExitSyscall:
                t = new Trap(TrapKind.Syscall, 0, 0, 0, default, false);
                return null;
            case Hvcommon.A64ExitKind.A64ExitSkip:
                t = new Trap(TrapKind.Skip, 0, 0, 0, default, false);
                return null;
            case Hvcommon.A64ExitKind.A64ExitSysReg:
                t = new Trap(TrapKind.Signal, (int)L.SIGILL, HV.IllIllOpc, pc, default, true);
                return null;
            default:
                SignalInfo s = sig!.Value;
                t = new Trap(TrapKind.Signal, s.Signo, s.Code, s.Addr(), at, true);
                return null;
        }
    }

    /// <summary>Emulates an EL0 read of an ID register or CTR_EL0 trapped with EC 0x18 (emulateA64SysReg).</summary>
    internal static bool EmulateA64SysReg(CommPage comm, in Hvcommon.IDRegisters ids)
    {
        ref CommPageData d = ref comm.D;
        if (d.Vector != HV.SlotLowerSync)
        {
            return false;
        }
        if (HV.ESREC(d.ESR) != HV.ECSysReg)
        {
            return false;
        }
        Hvcommon.SysRegISS iss = HV.DecodeSysRegISS(d.ESR);
        if (!ids.EmulateSysRegRead(iss, out ulong val))
        {
            return false;
        }
        if (iss.Rt < 31)
        {
            d.Regs[(int)iss.Rt] = val;
        }
        return true;
    }
}

/// <summary>The generated arm64 guest code (a64Stubs).</summary>
internal sealed record A64Stubs(byte[] Code, int Vectors, int Common, int Exit, int Reload, int ReloadEnd);

/// <summary>The run loop's class of a WHV_RUN_VP_EXIT_CONTEXT (exitKind).</summary>
internal enum ExitKind : byte
{
    /// <summary>The stub stopped the processor: HLT on amd64, a notification load on arm64.</summary>
    Stub,

    /// <summary>WHvCancelRunVirtualProcessor ended the run.</summary>
    Canceled,

    /// <summary>The guest touched a GPA that the partition does not map or allow.</summary>
    Memory,

    /// <summary>An exit that no correct guest produces.</summary>
    Fatal,
}

/// <summary>The decoded part of an exit context (exitInfo).</summary>
internal struct ExitInfo
{
    public ExitKind Kind;
    public uint Reason;
    public ulong PC;
    public byte Cpl;
    public ulong Gpa;
    public ulong Gva;
    public bool GvaValid;
    public bool GpaUnmapped;
    public bool Write;
    public bool Execute;
    public ulong Cpsr;

    /// <summary>Names the exit for error messages.</summary>
    public override readonly string ToString() => $"exit reason 0x{Reason:x} at pc 0x{PC:x}";

    /// <summary>Whether the guest was in kernel mode at the exit.</summary>
    public readonly bool InKernel(bool arm64) => arm64 ? (Cpsr & Whpx.A64PstateModeMask) != 0 : Cpl != 3;
}

/// <summary>What an exit from the stub means for the Switch loop (trapKind).</summary>
internal enum TrapKind : byte
{
    Syscall,
    Signal,
    Skip,
}

/// <summary>The classification of one exit from the stub (trap).</summary>
internal readonly record struct Trap(TrapKind Kind, int Signo, int Code, ulong Addr, AccessType Access, bool HasAddr)
{
    /// <summary>The return values of Switch (result).</summary>
    internal RunResult Result()
    {
        var info = new SignalInfo { Signo = Signo, Code = Code };
        if (HasAddr)
        {
            info.SetAddr(Addr);
        }
        return new RunResult(info, Access, Platform.ErrContextSignal);
    }
}

/// <summary>What a Switch returns to the Sentry (runResult).</summary>
internal readonly record struct RunResult(SignalInfo? Sig, AccessType At, Exception? Err)
{
    internal static RunResult Error(Exception err) => new(null, default, err);
}
