// Port of pkg/sentry/platform/kvm/machine_amd64.go, machine_amd64_unsafe.go,
// kvm_amd64.go (updateGlobalOnce), and kvm_amd64_unsafe.go: vCPU setup, the
// guest clock, exits from user mode, and the upper half of the kernel page
// tables.

using BigInteger = System.Numerics.BigInteger;
using Gvx.Abi;
using Gvx.Cpuid.Amd64;
using Gvx.Errors;
using PtraceRegs = Gvx.Abi.Amd64.PtraceRegs;
using Gvx.Ring0.Amd64;
using FpuPkg = Gvx.Sentry.Arch.Fpu.Amd64.Fpu;
using L = Gvx.Abi.Linux;
using MapOpts = Gvx.Ring0.Pagetables.Amd64.MapOpts;
using PageTablesT = Gvx.Ring0.Pagetables.Amd64.PageTables;
using PCIDsT = Gvx.Ring0.Pagetables.Amd64.PCIDs;
using R0 = Gvx.Ring0.Amd64.Ring0;

namespace Gvx.Sentry.Platform.Kvm;

/// <summary>A general protection fault that may be a CPUID instruction (tryCPUIDError).</summary>
public sealed class TryCPUIDError() : Exception("cpuid emulation failed");

public sealed partial class Vcpu
{
    // machine_amd64.go.
    internal const ushort FixedKernelPCID = 1;
    internal const ushort PoolPCIDs = 8;

    private const ulong DR6Reserved = 0xFFFF0FF0;
    private const ulong DRTrap0 = 0x1, DRTrap1 = 0x2, DRTrap2 = 0x4, DRTrap3 = 0x8, DRStep = 0x4000;

    private static int _cpuidFaultingWarned;

    /// <summary>The value that stands for the FP state in a signal frame (context.Fpstate).</summary>
    public ulong FpStateAddress => (ulong)System.Runtime.InteropServices.Marshal.UnsafeAddrOfPinnedArrayElement(_cell, 4);

    /// <summary>Sets up the vCPU registers for kernel entry (initArchState).</summary>
    internal Exception? InitArchState()
    {
        var sregs = new SystemRegs();
        var uregs = new UserRegs();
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
        sregs.CR3 = Machine.Kernel.PageTables!.CR3(false, 0);

        if (Kvm.HasGuestPCID)
        {
            PCIDs = PCIDsT.New(FixedKernelPCID + 1, PoolPCIDs);
        }
        if (SetCPUID() is { } err)
        {
            return err;
        }
        if (SetPAT() is { } perr)
        {
            return perr;
        }
        uregs.RIP = Kvm.Host.AddrOfStart();
        uregs.RAX = Self;
        uregs.RSP = CPU.StackTop();
        uregs.RFLAGS = R0.KernelFlagsSet;
        if (SetSystemRegisters(ref sregs) is { } serr)
        {
            return serr;
        }
        if (SetUserRegisters(ref uregs) is var errno && errno != Errno.NOERRNO)
        {
            return new Exception($"error setting user registers: {errno.HostMessage()}");
        }
        if (SetSystemTime() is { } terr)
        {
            return terr;
        }
        if (EnableCPUIDFaulting() is { } ferr && Interlocked.Exchange(ref _cpuidFaultingWarned, 1) == 0)
        {
            Gvx.Log.Warningf($"Application CPUID will be incorrect: {ferr.Message}");
        }
        return null;
    }

    private static long ScaledTSC(ulong rawFreq)
    {
        long scale = unchecked((long)(1UL << (int)Kvm.BitsForScaling));
        var ratio = new BigInteger(scale / (long)rawFreq);
        ratio *= new BigInteger(unchecked((long)Kvm.Host.Rdtsc()));
        ratio = EuclidDiv(ratio, new BigInteger(scale));
        // Go's big.Int.Int64 keeps the low 64 bits of the magnitude.
        ulong low = (ulong)(BigInteger.Abs(ratio) & ulong.MaxValue);
        long v = unchecked((long)low);
        return ratio.Sign < 0 ? -v : v;
    }

    private static BigInteger EuclidDiv(BigInteger x, BigInteger y)
    {
        BigInteger q = BigInteger.DivRem(x, y, out BigInteger r);
        if (r.Sign < 0)
        {
            q = y.Sign > 0 ? q - 1 : q + 1;
        }
        return q;
    }

    /// <summary>Sets the guest TSC (setSystemTime).</summary>
    internal Exception? SetSystemTime()
    {
        if (SetTSCOffset(Machine.TscOffset) is null)
        {
            return null;
        }
        if (!Machine.TscControl)
        {
            return SetSystemTimeLegacy();
        }
        if (GetTSCFreq(out ulong rawFreq) is not null)
        {
            return SetSystemTimeLegacy();
        }
        if (SetTSCFreq(1) is not null)
        {
            return SetSystemTimeLegacy();
        }
        try
        {
            long lastTSC = ScaledTSC(rawFreq);
            while (true)
            {
                if (SetTSC(unchecked((ulong)lastTSC + Machine.TscOffset)) is { } err)
                {
                    return err;
                }
                long nextTSC = ScaledTSC(rawFreq);
                if (lastTSC == nextTSC)
                {
                    return null;
                }
                lastTSC = nextTSC;
            }
        }
        finally
        {
            if (SetTSCFreq(rawFreq) is { } ferr)
            {
                throw new InvalidOperationException(ferr.Message);
            }
        }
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
        Kvm.Host.Bluepill(this);
        ulong faultAddr = Kvm.Host.ReadCR2();
        (ulong code, bool user) = Kvm.Host.ErrorCode(this);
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

    private ulong ReadAndResetDR6()
    {
        ulong dr6 = Kvm.Host.ReadDR6();
        Kvm.Host.WriteDR6(DR6Reserved);
        return dr6 ^ DR6Reserved;
    }

    /// <summary>Runs user code until an exit and converts the exit (SwitchToUser).</summary>
    public AccessType SwitchToUser(SwitchOpts switchOpts, ref SignalInfo info, out Exception? err)
    {
        ref PtraceRegs regs = ref switchOpts.Registers;
        if (!R0.IsCanonical(regs.Rip))
        {
            AccessType a = NonCanonical(regs.Rip, (int)L.SIGSEGV, ref info, out Exception e);
            err = e;
            return a;
        }
        if (!R0.IsCanonical(regs.Rsp))
        {
            AccessType a = NonCanonical(regs.Rsp, (int)L.SIGBUS, ref info, out Exception e);
            err = e;
            return a;
        }
        if (!R0.IsCanonical(regs.Fs_base))
        {
            AccessType a = NonCanonical(regs.Fs_base, (int)L.SIGBUS, ref info, out Exception e);
            err = e;
            return a;
        }
        if (!R0.IsCanonical(regs.Gs_base))
        {
            AccessType a = NonCanonical(regs.Gs_base, (int)L.SIGBUS, ref info, out Exception e);
            err = e;
            return a;
        }
        if (PCIDs is not null)
        {
            (switchOpts.UserPCID, bool requireFlushPCID) = PCIDs.Assign(switchOpts.PageTables!);
            switchOpts.KernelPCID = FixedKernelPCID;
            switchOpts.Flush = switchOpts.Flush || requireFlushPCID;
        }
        Kvm.Host.Bluepill(this);
        Vector vector = Kvm.Host.SwitchToUser(this, switchOpts);
        Exception e2;
        AccessType at;
        switch (vector)
        {
            case Vector.Syscall:
            case Vector.SyscallInt80:
                err = null;
                return AccessType.NoAccess;
            case Vector.PageFault:
                at = Fault((int)L.SIGSEGV, ref info, out e2);
                err = e2;
                return at;
            case Vector.Debug:
            {
                Kvm.Host.Bluepill(this);
                ulong dr6 = ReadAndResetDR6();
                int code = L.TRAP_BRKPT;
                if ((dr6 & DRStep) != 0)
                {
                    code = L.TRAP_TRACE;
                }
                else if ((dr6 & (DRTrap0 | DRTrap1 | DRTrap2 | DRTrap3)) != 0)
                {
                    code = L.TRAP_HWBKPT;
                }
                info = new SignalInfo { Signo = (int)L.SIGTRAP, Code = code };
                info.SetAddr(switchOpts.Registers.Rip);
                err = Platform.ErrContextSignal;
                return default;
            }
            case Vector.Breakpoint:
                info = new SignalInfo { Signo = (int)L.SIGTRAP, Code = L.SI_KERNEL };
                err = Platform.ErrContextSignal;
                return default;
            case Vector.GeneralProtectionFault:
            case Vector.SegmentNotPresent:
            case Vector.BoundRangeExceeded:
            case Vector.InvalidTSS:
            case Vector.StackSegmentFault:
                info = new SignalInfo { Signo = (int)L.SIGSEGV, Code = L.SI_KERNEL };
                info.SetAddr(switchOpts.Registers.Rip);
                err = vector == Vector.GeneralProtectionFault ? new TryCPUIDError() : Platform.ErrContextSignal;
                return default;
            case Vector.InvalidOpcode:
                info = new SignalInfo { Signo = (int)L.SIGILL, Code = 1 };
                info.SetAddr(switchOpts.Registers.Rip);
                err = Platform.ErrContextSignal;
                return default;
            case Vector.DivideByZero:
                info = new SignalInfo { Signo = (int)L.SIGFPE, Code = 1 };
                info.SetAddr(switchOpts.Registers.Rip);
                err = Platform.ErrContextSignal;
                return default;
            case Vector.Overflow:
                info = new SignalInfo { Signo = (int)L.SIGFPE, Code = 2 };
                info.SetAddr(switchOpts.Registers.Rip);
                err = Platform.ErrContextSignal;
                return default;
            case Vector.X87FloatingPointException:
            case Vector.SIMDFloatingPointException:
                info = new SignalInfo { Signo = (int)L.SIGFPE, Code = 7 };
                info.SetAddr(switchOpts.Registers.Rip);
                err = Platform.ErrContextSignal;
                return default;
            case (Vector)Kvm.Bounce:
                err = Platform.ErrContextInterrupt;
                return AccessType.NoAccess;
            case Vector.AlignmentCheck:
                info = new SignalInfo { Signo = (int)L.SIGBUS, Code = 2 };
                err = Platform.ErrContextSignal;
                return AccessType.NoAccess;
            case Vector.NMI:
                at = Fault((int)L.SIGBUS, ref info, out e2);
                err = e2;
                return at;
            default:
                throw new InvalidOperationException($"unexpected vector: 0x{(ulong)vector:x}");
        }
    }

    /// <summary>Records the host thread and its segment bases (loadSegments).</summary>
    internal void LoadSegments(ulong tid)
    {
        if (Kvm.Host.Sigaltstack(this) != Errno.NOERRNO)
        {
            throw new KvmThrowException("sigaltstack");
        }
        if (Kvm.HasFSGSBASE)
        {
            CPU.Registers().Fs_base = Kvm.Host.RdFsBase();
            CPU.Registers().Gs_base = Kvm.Host.RdGsBase();
        }
        else
        {
            CPU.Registers().Fs_base = Kvm.Host.ArchPrctlGet(L.ARCH_GET_FS, out Errno errno);
            if (errno != Errno.NOERRNO)
            {
                throw new KvmThrowException("getting FS segment");
            }
            CPU.Registers().Gs_base = Kvm.Host.ArchPrctlGet(L.ARCH_GET_GS, out errno);
            if (errno != Errno.NOERRNO)
            {
                throw new KvmThrowException("getting GS segment");
            }
        }
        Tid = tid;
    }

    private Exception? SetCPUID()
    {
        Errno errno = Kvm.Host.IoctlBuf(Fd, KvmConst.KVM_SET_CPUID2, Kvm.CpuidSupported.Bytes);
        return errno != Errno.NOERRNO ? new Exception($"error setting CPUID: {errno.HostMessage()}") : null;
    }

    private Exception? SetMSR(uint index, ulong data, string what)
    {
        var registers = new ModelControlRegisters { Nmsrs = 1 };
        registers.Entries[0].Index = index;
        registers.Entries[0].Data = data;
        Errno errno = Kvm.Host.IoctlBuf(Fd, KvmConst.KVM_SET_MSRS, KvmBytes.Of(ref registers));
        return errno != Errno.NOERRNO ? new Exception($"{what}: {errno.HostMessage()}") : null;
    }

    private Exception? SetPAT()
    {
        const uint msrIA32PAT = 0x277;
        const ulong patUC = 0x00, patWC = 0x01, patWB = 0x06;
        ulong data = (patWB << ((int)MemoryType.WriteBack * 8)) |
            (patWC << ((int)MemoryType.WriteCombine * 8)) |
            (patUC << ((int)MemoryType.Uncached * 8));
        return SetMSR(msrIA32PAT, data, "error setting PAT");
    }

    private Exception? GetTSCFreq(out ulong freq)
    {
        freq = Kvm.Host.Ioctl(Fd, KvmConst.KVM_GET_TSC_KHZ, 0, out Errno errno);
        if (errno != Errno.NOERRNO)
        {
            freq = 0;
            return new KvmErrnoException(errno);
        }
        return null;
    }

    private Exception? SetTSCFreq(ulong freq)
    {
        _ = Kvm.Host.Ioctl(Fd, KvmConst.KVM_SET_TSC_KHZ, freq, out Errno errno);
        return errno != Errno.NOERRNO ? new Exception($"error setting TSC frequency: {errno.HostMessage()}") : null;
    }

    private Exception? SetTSCOffset(ulong offset)
    {
        ulong[] cell = GC.AllocateArray<ulong>(1, pinned: true);
        cell[0] = offset;
        var da = new DeviceAttr
        {
            Group = KvmConst.KVM_VCPU_TSC_CTRL,
            Attr = KvmConst.KVM_VCPU_TSC_OFFSET,
            Addr = (ulong)System.Runtime.InteropServices.Marshal.UnsafeAddrOfPinnedArrayElement(cell, 0),
        };
        Errno errno = Kvm.Host.IoctlBuf(Fd, KvmConst.KVM_SET_DEVICE_ATTR, KvmBytes.Of(ref da));
        GC.KeepAlive(cell);
        return errno != Errno.NOERRNO ? new Exception($"error setting tsc offset: {errno.HostMessage()}") : null;
    }

    internal Exception? SetTSC(ulong value) => SetMSR(0x00000010, value, "error setting tsc");

    private Exception? EnableCPUIDFaulting() => SetMSR(0x140, 1, "error enabling CPUID faulting");

    internal Errno SetUserRegisters(ref UserRegs uregs) => Kvm.Host.IoctlBuf(Fd, KvmConst.KVM_SET_REGS, KvmBytes.Of(ref uregs));

    internal Errno GetUserRegisters(ref UserRegs uregs) => Kvm.Host.IoctlBuf(Fd, KvmConst.KVM_GET_REGS, KvmBytes.Of(ref uregs));

    private Exception? SetSystemRegisters(ref SystemRegs sregs)
    {
        Errno errno = Kvm.Host.IoctlBuf(Fd, KvmConst.KVM_SET_SREGS, KvmBytes.Of(ref sregs));
        return errno != Errno.NOERRNO ? new Exception($"error setting system registers: {errno.HostMessage()}") : null;
    }

    internal Errno GetSystemRegisters(ref SystemRegs sregs) => Kvm.Host.IoctlBuf(Fd, KvmConst.KVM_GET_SREGS, KvmBytes.Of(ref sregs));

    // bluepill_amd64.go: the ring0 hooks. They run only in the guest.

    /// <summary>Handles a kernel system call (KernelSyscall); guest only.</summary>
    public void KernelSyscall()
    {
        ref PtraceRegs regs = ref CPU.Registers();
        if (regs.Rax != ulong.MaxValue)
        {
            regs.Rip -= 2;
        }
        throw new PlatformNotSupportedException("ring0.HaltAndWriteFSBase runs only in the guest");
    }

    /// <summary>Handles a kernel exception (KernelException); a bounce only fixes the flags.</summary>
    public void KernelException(Vector vector)
    {
        ref PtraceRegs regs = ref CPU.Registers();
        if (vector == (Vector)Kvm.Bounce)
        {
            regs.Eflags &= ~R0.KernelFlagsClear;
            regs.Eflags |= R0.KernelFlagsSet;
            return;
        }
        throw new PlatformNotSupportedException("ring0.HaltAndWriteFSBase runs only in the guest");
    }
}

public sealed partial class Machine
{
    /// <summary>Sets the TSS address and creates every vCPU (initArchState).</summary>
    internal Exception? InitArchState()
    {
        _ = Kvm.Host.Ioctl(Fd, KvmConst.KVM_SET_TSS_ADDR, Kvm.ReservedMemory - (3 * Gvx.HostArch.PageSize), out Errno errno);
        if (errno != Errno.NOERRNO)
        {
            return new KvmErrnoException(errno);
        }
        Mu.Lock();
        try
        {
            for (int i = 0; i < MaxVCPUs; i++)
            {
                if (CreateVCPU(i, out _) is { } err)
                {
                    return err;
                }
            }
            if (MaxVCPUs > 0)
            {
                Vcpu c = VCPUsByID[0];
                ulong freq = Kvm.Host.Ioctl(c.Fd, KvmConst.KVM_GET_TSC_KHZ, 0, out Errno ferr);
                if (ferr != Errno.NOERRNO)
                {
                    Gvx.Log.Warningf($"Unable to read the TSC frequency: {ferr.HostMessage()}");
                }
                else
                {
                    TscFrequency = freq * 1000;
                }
            }
            Gvx.Log.Debugf($"Host TSC frequency: {TscFrequency} Hz.");
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Sets MaxVCPUs from KVM, the processor count, and the application cores (getMaxVCPU).</summary>
    internal void GetMaxVCPU()
    {
        ulong maxVCPUs = Kvm.Host.Ioctl(Fd, KvmConst.KVM_CHECK_EXTENSION, KvmConst.KVM_CAP_MAX_VCPUS, out Errno errno);
        if (errno != Errno.NOERRNO)
        {
            maxVCPUs = KvmConst.KVM_NR_VCPUS;
        }
        MaxVCPUs = (int)maxVCPUs;
        long rCPUs = Kvm.Host.Gomaxprocs();
        if (3 * rCPUs < MaxVCPUs)
        {
            MaxVCPUs = (int)(3 * rCPUs);
        }
        long desiredAppCores = ApplicationCores * 2;
        if (MaxVCPUs < desiredAppCores)
        {
            if ((long)maxVCPUs < desiredAppCores)
            {
                Gvx.Log.Warningf($"ApplicationCores is set too high: set to {desiredAppCores}, max on this machine is {maxVCPUs}. Your workload may experience unexpected timeouts.");
                MaxVCPUs = (int)maxVCPUs;
            }
            else
            {
                MaxVCPUs = (int)desiredAppCores;
            }
        }
    }

    private void MapUpperHalfRegion(PageTablesT pageTable, ulong @virtual, ulong translateVirt, ulong length, MapOpts opts)
    {
        while (length != 0)
        {
            if (!Kvm.TranslateToPhysical(translateVirt, out ulong physical, out ulong plength) || plength == 0)
            {
                throw new InvalidOperationException($"impossible translation: virtual {@virtual:x} translateVirt {translateVirt:x} length {length:x}");
            }
            if (plength > length)
            {
                plength = length;
            }
            pageTable.Map(new Addr(R0.KernelStartAddress | @virtual), plength, opts, physical);
            length -= plength;
            @virtual += plength;
            translateVirt += plength;
        }
    }

    /// <summary>Maps the host text and the ring0 entries into the upper half (mapUpperHalf).</summary>
    internal void MapUpperHalf(PageTablesT pageTable)
    {
        Exception? err = Kvm.ApplyVirtualRegions(vr =>
        {
            if (Kvm.ExcludeVirtualRegion(vr) || vr.Filename == "[vsyscall]")
            {
                return false;
            }
            if (vr.AccessType.Execute)
            {
                MapUpperHalfRegion(pageTable, vr.Virtual, vr.Virtual, vr.Length, new MapOpts(AccessType.ExecuteOnly, true, false, default));
            }
            return false;
        });
        if (err is not null)
        {
            throw new InvalidOperationException($"error parsing /proc/self/maps: {err.Message}");
        }
        foreach ((ulong start, ulong end) in Kernel.EntryRegions())
        {
            MapUpperHalfRegion(pageTable, start, start, end - start, new MapOpts(AccessType.ReadWrite, true, false, default));
        }
    }
}

public static partial class Kvm
{
    /// <summary>Whether the host reads FS and GS bases directly (hasFSGSBASE).</summary>
    internal static bool HasFSGSBASE;

    /// <summary>Whether the guest has PCIDs (hasGuestPCID).</summary>
    internal static bool HasGuestPCID;

    /// <summary>The TSC scaling precision of the host (bitsForScaling).</summary>
    internal static long BitsForScaling;

    /// <summary>The CPUID the guest gets (cpuidSupported).</summary>
    internal static CpuidEntries CpuidSupported = NewCpuidSupported();

    internal static CpuidEntries NewCpuidSupported() => new() { Nr = KvmConst.KVM_NR_CPUID_ENTRIES };

    private static long GetBitsForScaling()
    {
        FeatureSet fs = Host.HostFeatureSet();
        if (fs.Intel())
        {
            return 48;
        }
        if (fs.AMD())
        {
            return 32;
        }
        return 63;
    }

    /// <summary>Initializes the process-wide state on first use (updateGlobalOnce).</summary>
    internal static Exception? UpdateGlobalOnce(int fd)
    {
        HasFSGSBASE = Host.HostFeatureSet().UseFSGSBASE();
        FpuPkg.InitHostState();
        BitsForScaling = GetBitsForScaling();
        if (UpdateSystemValues(fd) is { } err)
        {
            return err;
        }
        var fs = new FeatureSet(CpuidSupported);
        HasGuestPCID = fs.HasFeature(Feature.X86FeaturePCID);
        if (Host.HostFeatureSet().UseXsave())
        {
            Feature.X86FeatureOSXSAVE.Set(CpuidSupported);
        }
        Feature.X86FeatureVMX.Unset(CpuidSupported);
        Feature.X86FeatureSVM.Unset(CpuidSupported);
        R0.Init(new FeatureSet(CpuidSupported));
        InitFaultBlocks();
        PhysicalInit();
        return null;
    }

    /// <summary>Reads the run area size and the supported CPUID (updateSystemValues).</summary>
    private static Exception? UpdateSystemValues(int fd)
    {
        ulong sz = Host.Ioctl(fd, KvmConst.KVM_GET_VCPU_MMAP_SIZE, 0, out Errno errno);
        if (errno != Errno.NOERRNO)
        {
            return new Exception($"getting VCPU mmap size: {errno.HostMessage()}");
        }
        RunDataSize = sz;
        errno = Host.IoctlBuf(fd, KvmConst.KVM_GET_SUPPORTED_CPUID, CpuidSupported.Bytes);
        if (errno != Errno.NOERRNO && errno != Errno.ENOMEM)
        {
            return new Exception($"getting supported CPUID: {errno.HostMessage()}");
        }
        errno = Host.IoctlBuf(fd, KvmConst.KVM_GET_SUPPORTED_CPUID, CpuidSupported.Bytes);
        if (errno != Errno.NOERRNO)
        {
            return new Exception($"getting supported CPUID (2nd attempt): {errno.HostMessage()}");
        }
        return null;
    }

    /// <summary>Sets 8 GiB fault blocks (initFaultBlocks).</summary>
    internal static void InitFaultBlocks()
    {
        FaultBlockSize = 8UL << 30;
        FaultBlockMask = ~(FaultBlockSize - 1);
    }

    /// <summary>Sets 4 TiB fault blocks for a fully mapped address space (archOverrideFaultBlocks).</summary>
    internal static void ArchOverrideFaultBlocks()
    {
        FaultBlockSize = 1UL << 42;
        FaultBlockMask = ~(FaultBlockSize - 1);
    }
}
