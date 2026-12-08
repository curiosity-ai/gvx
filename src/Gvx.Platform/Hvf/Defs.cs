// Port of the host-independent parts of pkg/sentry/platform/hvf: exit.go,
// exit_arm64.go, bluepill_arm64.go, comm_arm64.go, sysreg_arm64.go,
// host_darwin_arm64.go, the constants and error text of hv_darwin.go and
// hv_darwin_arm64.go, and the kernel layout of kernel_darwin_arm64.go.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Sentry.Platform.Hvcommon;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;
using L = Gvx.Abi.Linux;

namespace Gvx.Sentry.Platform.Hvf;

/// <summary>Package-level declarations of pkg/sentry/platform/hvf.</summary>
public static partial class Hvf
{
    /// <summary>The registration key (PlatformName).</summary>
    public const string PlatformName = "hvf";

    internal const ulong PageSize4K = 4096;
    internal const ulong PageMask4K = PageSize4K - 1;
    internal const int PageShift = 12;
    internal const ulong MinUserAddr = 0x10000;

    /// <summary>The window that one fault maps (mapUnit).</summary>
    internal const ulong MapUnitSize = 2 << 20;

    /// <summary>The Apple silicon host page and the Stage-2 granule (hostPageSize).</summary>
    internal const ulong HostPageSize = 0x4000;

    /// <summary>The end of the user address range (maxUserAddress).</summary>
    internal const ulong MaxUserAddress = HV.MaxUserAddrA64;

    /// <summary>The first address of the TTBR1 range (userUpperStart).</summary>
    internal const ulong UserUpperStart = 0xffff_0000_0000_0000;

    // Linux si_code values shared by the exit decoders.
    internal const int SigIllIllOpc = HV.IllIllOpc;
    internal const int SigBusAdrAln = HV.BusAdrAln;
    internal const int SigBusAdrErr = HV.BusAdrErr;
    internal const int SigBusObjErr = HV.BusObjErr;
    internal const int SigSegvMap = HV.SegvMapErr;
    internal const int SigSegvAcc = HV.SegvAccErr;

    /// <summary>A stage-2 abort during a stage-1 table walk (issS1PTW).</summary>
    internal const ulong IssS1PTW = 1 << 7;

    // The EL1 vector page.
    internal const int VectorSlotCount = HV.VectorSlots;
    internal const int VectorSlotSize = HV.VectorSlotSize;
    internal const int VectorCommonOffset = HV.VectorCommonOffset;
    internal const int VectorReloadOffset = 0x8b8;
    internal const int VectorCounterProbeOffset = 0xf00;
    internal const ulong VecCurrentELSPxSync = HV.SlotCurrentSPxSync;
    internal const ulong VecLowerELSync = HV.SlotLowerSync;
    internal const ulong VecLowerELIRQ = HV.SlotLowerIRQ;
    internal const ulong VecLowerELSError = HV.SlotLowerSError;

    // CommPage offsets past the shared header.
    internal const int CommOffFlags = 304;
    internal const int CommOffRoot = 312;
    internal const int CommOffVRegs = 320;
    internal const int CommOffFPSR = 832;
    internal const int CommOffFPCR = 840;

    internal const ulong FlagFlushTLB = HV.A64FlagReloadTTBR0;
    internal const ulong FlagFlushICache = HV.A64FlagFlushICache;

    // EL1 system register values.
    internal const ulong CntvCtlMasked = 2;
    internal const ulong PstateModeMask = 0x1f;
    internal const ulong PstateUserMask = 0xf0000000;

    /// <summary>The RES1 bits of SCTLR_EL1 on cores without the matching features (sctlrRes1).</summary>
    internal const ulong SctlrRes1 = (1 << 11) | (1 << 20) | (1 << 22) | (1 << 23) | (1 << 28) | (1 << 29);

    /// <summary>MMU, caches, SP alignment checks, and EL0 WFI and WFE (sctlrEL1).</summary>
    internal const ulong SctlrEL1 = HV.SCTLREL1Set | (1 << 3) | (1 << 4) | (1 << 16) | (1 << 18) | SctlrRes1;

    // The TTBR1 kernel layout.
    internal const ulong KernelBaseVA = 0xffff_ff00_0000_0000;
    internal const ulong KernelVectorVA = KernelBaseVA;
    internal const ulong KernelCommBaseVA = KernelBaseVA + 0x10000;
    internal const ulong KernelCommStride = 2 * PageSize4K;
    internal const int KernelCommPages = 64;

    /// <summary>The address of the stub reload routine (reloadAddr).</summary>
    internal const ulong ReloadAddr = KernelVectorVA + VectorReloadOffset;

    /// <summary>The TTBR1 address of the EL1 counter probe (counterProbeAddr).</summary>
    internal const ulong CounterProbeAddr = KernelVectorVA + VectorCounterProbeOffset;

    // hv_memory_flags_t.
    internal const ulong HvMemoryRead = 1 << 0;
    internal const ulong HvMemoryWrite = 1 << 1;
    internal const ulong HvMemoryExec = 1 << 2;

    // Hypervisor.framework return codes (hv_error.h).
    internal const uint HvSuccess = 0;
    internal const uint HvErrGeneral = 0xfae94001;
    internal const uint HvErrBusy = 0xfae94002;
    internal const uint HvErrBadArg = 0xfae94003;
    internal const uint HvErrNoRes = 0xfae94005;
    internal const uint HvErrNoDevice = 0xfae94006;
    internal const uint HvErrDenied = 0xfae94007;
    internal const uint HvErrFault = 0xfae94008;
    internal const uint HvErrUnsupport = 0xfae9400f;

    // Register identifiers (hv_vcpu_types.h).
    internal const uint HvRegX0 = 0;
    internal const uint HvRegPC = 31;
    internal const uint HvRegFPCR = 32;
    internal const uint HvRegFPSR = 33;
    internal const uint HvRegCPSR = 34;
    internal const uint HvSimdFPRegQ0 = 0;

    // System register identifiers.
    internal const uint HvSysRegIDAA64PFR0 = 0xc020;
    internal const uint HvSysRegIDAA64PFR1 = 0xc021;
    internal const uint HvSysRegIDAA64ISAR0 = 0xc030;
    internal const uint HvSysRegIDAA64ISAR1 = 0xc031;
    internal const uint HvSysRegIDAA64MMFR0 = 0xc038;
    internal const uint HvSysRegIDAA64MMFR1 = 0xc039;
    internal const uint HvSysRegIDAA64MMFR2 = 0xc03a;
    internal const uint HvSysRegMIDR = 0xc000;
    internal const uint HvSysRegSCTLR = 0xc080;
    internal const uint HvSysRegCPACR = 0xc082;
    internal const uint HvSysRegTTBR0 = 0xc100;
    internal const uint HvSysRegTTBR1 = 0xc101;
    internal const uint HvSysRegTCR = 0xc102;
    internal const uint HvSysRegSPEL0 = 0xc208;
    internal const uint HvSysRegMAIR = 0xc510;
    internal const uint HvSysRegVBAR = 0xc600;
    internal const uint HvSysRegCNTKCTL = 0xc708;
    internal const uint HvSysRegTPIDREL0 = 0xde82;
    internal const uint HvSysRegTPIDRRO = 0xde83;
    internal const uint HvSysRegCNTVCTL = 0xdf19;
    internal const uint HvSysRegSPEL1 = 0xe208;

    // hv_vcpu_exit_t reasons.
    internal const uint HvExitReasonCanceled = 0;
    internal const uint HvExitReasonException = 1;
    internal const uint HvExitReasonUnknown = 3;

    // Feature register identifiers of hv_feature_reg_t.
    internal const uint HvFeatureRegIDAA64ISAR0 = 2;
    internal const uint HvFeatureRegIDAA64ISAR1 = 3;
    internal const uint HvFeatureRegIDAA64MMFR2 = 6;
    internal const uint HvFeatureRegIDAA64PFR0 = 7;

    /// <summary>The IPA size of Apple silicon VMs without the default IPA size query (defaultIPABits).</summary>
    internal const uint DefaultIPABits = 36;

    /// <summary>The name of a framework return code (hvCodeName).</summary>
    internal static string HvCodeName(uint code) => code switch
    {
        HvErrGeneral => "HV_ERROR (a missing com.apple.security.hypervisor entitlement also reports this code)",
        HvErrBusy => "HV_BUSY",
        HvErrBadArg => "HV_BAD_ARGUMENT",
        HvErrNoRes => "HV_NO_RESOURCES",
        HvErrNoDevice => "HV_NO_DEVICE",
        HvErrDenied => "HV_DENIED",
        HvErrFault => "HV_FAULT",
        HvErrUnsupport => "HV_UNSUPPORTED",
        _ => "unknown return code",
    };

    /// <summary>The framework code that err holds, or false (hvCode).</summary>
    internal static bool HvCode(Exception? err, out uint code)
    {
        switch (err)
        {
            case HvError he:
                code = he.Code;
                return true;
            case WrappedError w:
                foreach (Exception e in w.Wrapped)
                {
                    if (HvCode(e, out code))
                    {
                        return true;
                    }
                }
                break;
        }
        code = 0;
        return false;
    }

    /// <summary>Converts the low 32 bits of a framework result into an error (hvResult).</summary>
    internal static Exception? HvResult(string fn, ulong r1)
    {
        uint code = (uint)r1;
        return code != HvSuccess ? new HvError(fn, code) : null;
    }

    /// <summary>Builds the EL1 vector page with the counter probe (buildVectorPage).</summary>
    internal static byte[] BuildVectorPage()
    {
        byte[] page = HV.BuildA64VectorPage(new A64StubOptions
        {
            SpillFP = true,
            ReloadTTBR0 = true,
            OffFlags = CommOffFlags,
            OffRoot = CommOffRoot,
            OffVRegs = CommOffVRegs,
            OffFPSR = CommOffFPSR,
            OffFPCR = CommOffFPCR,
        }, out _, out int reloadOff, out int reloadEnd);
        if (reloadOff != VectorReloadOffset)
        {
            throw new InvalidOperationException($"hvf: vector spill routine ends at 0x{reloadOff:x}, want 0x{VectorReloadOffset:x}");
        }
        if (reloadEnd > VectorCounterProbeOffset)
        {
            throw new InvalidOperationException($"hvf: reload routine end 0x{reloadEnd:x} overlaps counter probe at 0x{VectorCounterProbeOffset:x}");
        }
        // A probe that reads the guest CNTVCT_EL0 into X0 and returns with HVC #0.
        ReadOnlySpan<uint> probe = [HV.ISB, HV.MRS(0, HV.MakeSysReg(3, 3, 14, 0, 2)), HV.HVC(0)];
        for (int i = 0; i < probe.Length; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(VectorCounterProbeOffset + i * 4), probe[i]);
        }
        return page;
    }

    /// <summary>Decodes the state that the EL1 stub spilled (decodeStubExit).</summary>
    internal static ExitAction DecodeStubExit(ulong vec, ulong esr, ulong far, ulong pc, ulong sp)
    {
        if (vec != VecLowerELSync)
        {
            return new ExitAction(ExitKind.Internal, null, default,
                new Exception($"hvf: unexpected guest exception vector {vec} (esr=0x{esr:x} far=0x{far:x} elr=0x{pc:x})"));
        }
        return HV.DecodeA64SyncException(esr, far, pc, sp, out SignalInfo? sig, out AccessType at) switch
        {
            A64ExitKind.A64ExitSyscall => new ExitAction(ExitKind.Syscall),
            A64ExitKind.A64ExitSkip => new ExitAction(ExitKind.WFx),
            A64ExitKind.A64ExitSysReg => new ExitAction(ExitKind.SysReg),
            _ => new ExitAction(ExitKind.Signal, sig, at),
        };
    }

    /// <summary>Decodes an exception that the framework reports without the stub (decodeHypervisorExit).</summary>
    internal static ExitAction DecodeHypervisorExit(ulong syndrome, ulong virtualAddress, ulong physicalAddress)
    {
        ulong ec = HV.ESREC(syndrome);
        return ec switch
        {
            HV.ECInstrAbortLower or HV.ECDataAbortLower => DecodeStage2Abort(syndrome, virtualAddress, physicalAddress),
            HV.ECSysReg => new ExitAction(ExitKind.SysReg),
            HV.ECWFx => new ExitAction(ExitKind.WFx),
            _ => new ExitAction(ExitKind.Internal, null, default, new Exception(
                $"hvf: unexpected hypervisor exception class 0x{ec:x} (syndrome=0x{syndrome:x} va=0x{virtualAddress:x} ipa=0x{physicalAddress:x})")),
        };
    }

    /// <summary>Classifies an abort that the stage-2 tables raise (decodeStage2Abort).</summary>
    internal static ExitAction DecodeStage2Abort(ulong syndrome, ulong va, ulong ipa)
    {
        if ((syndrome & IssS1PTW) != 0)
        {
            return new ExitAction(ExitKind.Internal, null, default, new Exception(
                $"hvf: stage-2 abort during a stage-1 table walk (syndrome=0x{syndrome:x} va=0x{va:x} ipa=0x{ipa:x})"));
        }
        // hostarch.UntaggedUserAddr of arm64, the only architecture of the engine.
        ulong addr = (ulong)((long)(va << 8) >> 8);
        AccessType at = HostArch.EsrAccessType(syndrome);
        ulong fsc = HV.ESRFSC(syndrome);
        if (fsc >= HV.FSCPermissionL1 && fsc <= HV.FSCPermissionL3)
        {
            return SignalAction((int)L.SIGSEGV, SigSegvAcc, addr, at);
        }
        if (fsc >= HV.FSCTranslationL0 && fsc <= HV.FSCTranslationL3)
        {
            return SignalAction((int)L.SIGBUS, SigBusAdrErr, addr, at);
        }
        return SignalAction((int)L.SIGBUS, SigBusObjErr, addr, at);
    }

    internal static ExitAction SignalAction(int signo, int code, ulong addr, AccessType at)
    {
        var info = new SignalInfo { Signo = signo, Code = code };
        info.SetAddr(addr);
        return new ExitAction(ExitKind.Signal, info, at);
    }

    /// <summary>Whether an EL1 PC lies before the HVC of the spill routine (inSpillRoutine).</summary>
    internal static bool InSpillRoutine(ulong pc) => pc >= KernelVectorVA && pc < ReloadAddr;
}

/// <summary>A failed Hypervisor.framework call (hvError).</summary>
internal sealed class HvError(string fn, uint code) : Exception($"hvf: {fn} failed: {Hvf.HvCodeName(code)} (0x{code:x8})")
{
    public string Fn { get; } = fn;

    public uint Code { get; } = code;
}

/// <summary>The class of a guest exit (exitKind).</summary>
internal enum ExitKind
{
    Syscall,
    Signal,
    SysReg,
    WFx,
    Bounce,
    CPUID,
    Internal,
}

/// <summary>The outcome of decoding one exit (exitAction).</summary>
internal readonly record struct ExitAction(ExitKind Kind, SignalInfo? Info = null, AccessType At = default, Exception? Err = null);

/// <summary>The 4 KiB page that the EL1 stub and the Sentry share (CommPage).</summary>
[StructLayout(LayoutKind.Explicit, Size = 4096)]
internal struct HvfCommPageData
{
    [FieldOffset(HV.CommOffRegs)] public Array31<ulong> Regs;
    [FieldOffset(HV.CommOffSP)] public ulong SP;
    [FieldOffset(HV.CommOffPC)] public ulong PC;
    [FieldOffset(HV.CommOffPstate)] public ulong Pstate;
    [FieldOffset(HV.CommOffTLS)] public ulong TLS;
    [FieldOffset(HV.CommOffFaultAddr)] public ulong FaultAddr;
    [FieldOffset(HV.CommOffESR)] public ulong ESR;
    [FieldOffset(HV.CommOffVector)] public ulong Vector;
    [FieldOffset(Hvf.CommOffFlags)] public ulong Flags;
    [FieldOffset(Hvf.CommOffRoot)] public ulong Root;
    [FieldOffset(Hvf.CommOffFPSR)] public ulong FPSR;
    [FieldOffset(Hvf.CommOffFPCR)] public ulong FPCR;
}
