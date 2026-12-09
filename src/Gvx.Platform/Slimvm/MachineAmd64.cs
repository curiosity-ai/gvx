// Port of pkg/sentry/platform/slimvm/machine_amd64.go,
// machine_amd64_unsafe.go, slimvm_amd64.go (updateGlobalOnce), and
// slimvm_amd64_unsafe.go: vCPU setup, exits from user mode, and the upper
// half of the kernel page tables.

using Gvx.Abi;
using Gvx.Cpuid.Amd64;
using Gvx.Errors;
using Gvx.Ring0.Amd64;
using Gvx.Sentry.Platform.Kvm;
using L = Gvx.Abi.Linux;
using MapOpts = Gvx.Ring0.Pagetables.Amd64.MapOpts;
using PageTablesT = Gvx.Ring0.Pagetables.Amd64.PageTables;
using PtraceRegs = Gvx.Abi.Amd64.PtraceRegs;
using R0 = Gvx.Ring0.Amd64.Ring0;
using Ring0Pkg = Gvx.Ring0.Ring0;

namespace Gvx.Sentry.Platform.Slimvm;

public sealed partial class Vcpu
{
    /// <summary>Sets up the vCPU registers for kernel entry (initArchState).</summary>
    internal Exception? InitArchState()
    {
        var sregs = new SystemRegs();
        var uregs = new UserRegs();
        // AMD CPUs have no CPUID faulting; 1 keeps SwitchToUser from
        // enabling it.
        FeatureSet fs = Slimvm.Host.HostFeatureSet();
        if (fs.AMD())
        {
            Ring0Pkg.CPUVendor = Ring0Pkg.CPUAMD;
            CpuidFaultingEnable = 1;
        }
        else
        {
            Ring0Pkg.CPUVendor = Ring0Pkg.CPUIntel;
            CpuidFaultingEnable = 0;
        }
        sregs.CR0 = CPU.CR0();
        sregs.CR4 = CPU.CR4();
        sregs.EFER = CPU.EFER();
        (sregs.IDT.Base, sregs.IDT.Limit) = CPU.IDT();
        (sregs.GDT.Base, sregs.GDT.Limit) = CPU.GDT();
        sregs.CS.Load(R0.KernelCodeSegment, R0.Kcode);
        sregs.DS.Load(R0.UserDataSegment, R0.Udata);
        sregs.ES.Load(R0.UserDataSegment, R0.Udata);
        sregs.SS.Load(R0.KernelDataSegment, R0.Kdata);
        sregs.FS.Load(R0.UserDataSegment, R0.Udata);
        sregs.GS.Load(R0.UserDataSegment, R0.Udata);
        (ulong tssBase, ushort tssLimit, int tss) = CPU.TSS();
        sregs.TR.Load(CPU.GdtSpan[tss], R0.Tss);
        sregs.TR.Base = tssBase;
        sregs.TR.Limit = tssLimit;
        sregs.LDT.Base = 0;
        sregs.LDT.Limit = 0;
        sregs.LDT.Selector = 0;
        sregs.LDT.Typ = 0x2;
        sregs.LDT.Present = 0x1;
        sregs.CR3 = Machine.Kernel.PageTables!.CR3(false, 0);
        // setCPUID is a no-op: the module answers CPUID itself.
        uregs.RIP = Slimvm.Host.AddrOfStart();
        uregs.RAX = Self;
        uregs.RSP = CPU.StackTop();
        uregs.RFLAGS = R0.KernelFlagsSet;
        Config.SysRegs = sregs;
        Config.UserRegs = uregs;
        // Go allocates a floating point state buffer here that nothing
        // reads; setSystemTime is a no-op.
        return null;
    }

    private static AccessType NonCanonical(ulong addr, int signal, ref SignalInfo info, out Exception err)
    {
        info = new SignalInfo { Signo = signal, Code = L.SI_KERNEL };
        info.SetAddr(addr);
        err = Platform.ErrContextSignal;
        return AccessType.NoAccess;
    }

    /// <summary>Converts a fault exit to a signal (fault).</summary>
    private AccessType Fault(int signal, ref SignalInfo info, out Exception err)
    {
        Slimvm.Host.Bluepill(this);
        ulong faultAddr = Slimvm.Host.ReadCR2();
        (ulong code, bool user) = Slimvm.Host.ErrorCode(this);
        if (!user)
        {
            err = Platform.ErrContextInterrupt;
            return AccessType.NoAccess;
        }
        info = new SignalInfo { Signo = signal };
        info.SetAddr(faultAddr);
        var accessType = default(AccessType);
        if (signal == (int)L.SIGSEGV)
        {
            accessType = new AccessType((code & (1 << 1)) == 0, (code & (1 << 1)) != 0, (code & (1 << 4)) != 0);
        }
        info.Code = !accessType.Write && !accessType.Execute ? 1 : 2;
        err = Platform.ErrContextSignal;
        return accessType;
    }

    // A signal with the faulting instruction's address; the next entry
    // restores fully.
    private AccessType Signal(ref SignalInfo info, int signo, int code, ulong rip, out Exception err)
    {
        FullRestore = true;
        info = new SignalInfo { Signo = signo, Code = code };
        info.SetAddr(rip);
        err = Platform.ErrContextSignal;
        return default;
    }

    /// <summary>Runs user code until an exit and converts the exit (SwitchToUser).</summary>
    public AccessType SwitchToUser(SwitchOpts switchOpts, ref SignalInfo info, out Exception? err)
    {
        ref PtraceRegs regs = ref switchOpts.Registers;
        Exception e;
        AccessType at;
        if (!R0.IsCanonical(regs.Rip))
        {
            at = NonCanonical(regs.Rip, (int)L.SIGSEGV, ref info, out e);
            err = e;
            return at;
        }
        if (!R0.IsCanonical(regs.Rsp))
        {
            at = NonCanonical(regs.Rsp, (int)L.SIGBUS, ref info, out e);
            err = e;
            return at;
        }
        if (!R0.IsCanonical(regs.Fs_base))
        {
            at = NonCanonical(regs.Fs_base, (int)L.SIGBUS, ref info, out e);
            err = e;
            return at;
        }
        if (!R0.IsCanonical(regs.Gs_base))
        {
            at = NonCanonical(regs.Gs_base, (int)L.SIGBUS, ref info, out e);
            err = e;
            return at;
        }
        SlimvmAddressSpace? localAS = Active;
        if (Slimvm.HasGuestPCID && localAS is not null)
        {
            ushort pcid = localAS.Pcid;
            if (pcid == 0)
            {
                pcid = Slimvm.AssignPCID(ref localAS.Pcid);
            }
            if (pcid != 0 && !ActivePCIDs.Test(pcid))
            {
                switchOpts.Flush = true;
                ActivePCIDs.Set(pcid);
            }
            switchOpts.KernelPCID = Slimvm.FixedKernelPCID;
            switchOpts.UserPCID = pcid;
        }
        Slimvm.Host.Bluepill(this);
        _ = switchOpts.PageTables!.PrefaultRootTable();
        if (CpuidFaultingEnable == 0)
        {
            Slimvm.Host.SetCPUIDFaulting(true);
            CpuidFaultingEnable = 1;
        }
        _ = CPU.PrefaultIDT();
        Vector vector = Slimvm.Host.SwitchToUser(this, switchOpts);
        ulong rip = switchOpts.Registers.Rip;
        switch (vector)
        {
            case Vector.Syscall:
            case Vector.SyscallInt80:
                err = null;
                return AccessType.NoAccess;
            case Vector.PageFault:
                at = Fault((int)L.SIGSEGV, ref info, out e);
                err = e;
                return at;
            case Vector.Debug:
                // SlimVM does not expose DR6, so single steps and hardware
                // breakpoints look alike; ptrace expects TRAP_TRACE.
                at = Signal(ref info, (int)L.SIGTRAP, 2, rip, out e);
                err = e;
                return at;
            case Vector.Breakpoint:
                at = Signal(ref info, (int)L.SIGTRAP, L.SI_KERNEL, rip, out e);
                err = e;
                return at;
            case Vector.GeneralProtectionFault:
                at = Signal(ref info, (int)L.SIGSEGV, L.SI_KERNEL, rip, out _);
                err = new SlimvmTryCPUIDError();
                return at;
            case Vector.SegmentNotPresent:
            case Vector.BoundRangeExceeded:
            case Vector.InvalidTSS:
            case Vector.StackSegmentFault:
                at = Signal(ref info, (int)L.SIGSEGV, L.SI_KERNEL, rip, out e);
                err = e;
                return at;
            case Vector.InvalidOpcode:
                at = Signal(ref info, (int)L.SIGILL, 1, rip, out e);
                err = e;
                return at;
            case Vector.DivideByZero:
            case Vector.Overflow:
                at = Signal(ref info, (int)L.SIGFPE, 1, rip, out e);
                err = e;
                return at;
            case Vector.X87FloatingPointException:
            case Vector.SIMDFloatingPointException:
                at = Signal(ref info, (int)L.SIGFPE, 7, rip, out e);
                err = e;
                return at;
            case (Vector)Slimvm.Bounce:
                err = Platform.ErrContextInterrupt;
                return AccessType.NoAccess;
            case Vector.AlignmentCheck:
                FullRestore = true;
                info = new SignalInfo { Signo = (int)L.SIGBUS, Code = 2 };
                err = Platform.ErrContextSignal;
                return AccessType.NoAccess;
            case Vector.NMI:
                FullRestore = true;
                at = Fault((int)L.SIGBUS, ref info, out e);
                err = e;
                return at;
            default:
                throw new InvalidOperationException($"unexpected vector: 0x{(ulong)vector:x}");
        }
    }
}

public sealed partial class Machine
{
    /// <summary>Sets the legacy TSS address below the reserved memory (initArchState).</summary>
    internal Exception? InitArchState()
    {
        _ = Slimvm.Host.Ioctl(Slimvm.SlimvmFD, SlimvmConst.SLIMVM_SET_TSS_ADDR, SlimvmConst.ReservedMemory - (3 * 4096), out Errno errno);
        return errno != Errno.NOERRNO ? new SlimvmErrnoException(errno) : null;
    }

    /// <summary>Sizes the vCPU pool: three per Go processor, at least two per application core (getMaxVCPU).</summary>
    internal void GetMaxVCPU()
    {
        long n = 3L * Slimvm.Host.Gomaxprocs();
        long d = 2 * ApplicationCores;
        if (n < d)
        {
            n = d;
        }
        if (n > SlimvmConst.SLIMVM_NR_VCPUS)
        {
            n = SlimvmConst.SLIMVM_NR_VCPUS;
        }
        if (n < 1)
        {
            n = 1;
        }
        MaxVCPUs = (int)n;
    }

    /// <summary>Maps every physical region into the upper half (mapUpperHalf).</summary>
    internal void MapUpperHalf(PageTablesT pageTable)
    {
        foreach (SlimvmPhysicalRegion pr in Slimvm.PhysicalRegions)
        {
            pageTable.Map(new Addr(R0.KernelStartAddress | pr.Virtual), pr.Length, new MapOpts(AccessType.AnyAccess, false, false, default), pr.Physical);
        }
    }
}

public static partial class Slimvm
{
    /// <summary>The guest has PCIDs (hasGuestPCID).</summary>
    internal static bool HasGuestPCID;

    private static Exception? UpdateSystemValues()
    {
        FeatureSet featureSet = Host.HostFeatureSet();
        HasGuestPCID = featureSet.HasFeature(Feature.X86FeaturePCID);
        Gvx.Log.Infof($"CPU support GuestPCID: {(HasGuestPCID ? "true" : "false")}");
        return null;
    }

    /// <summary>The process-wide setup of the first machine (updateGlobalOnce).</summary>
    private static Exception? UpdateGlobalOnce()
    {
        Exception? err = UpdateSystemValues();
        R0.Init(Host.HostFeatureSet());
        // slimvm.ko's EPT walks four levels only.
        R0.DisableLA57();
        Gvx.Ring0.Pagetables.Amd64.Pagetables.DisableLA57();
        PhysicalInit();
        InitPCIDs();
        SaveSignalHandler();
        return err;
    }
}
