// Port of pkg/sentry/platform/kvm/bluepill.go, bluepill_unsafe.go,
// bluepill_amd64.go, and bluepill_amd64_unsafe.go: the host side of the
// bluepill, which runs a vCPU with KVM_RUN on behalf of a thread whose
// signal context it receives, and handles the exits.
//
// Go enters bluepillHandler from a signal frame built by its assembly; the
// port takes the frame as a UContext64. The frame's RAX holds the vCPU
// handle (Vcpu.Self), as Go's holds the vCPU address.

using System.Collections.Concurrent;
using Gvx.Errors;
using PtraceRegs = Gvx.Abi.Amd64.PtraceRegs;
using Gvx.Ring0.Amd64;
using R0 = Gvx.Ring0.Amd64.Ring0;
using SignalContext64 = Gvx.Sentry.Arch.Amd64.SignalContext64;
using UContext64 = Gvx.Sentry.Arch.Amd64.UContext64;

namespace Gvx.Sentry.Platform.Kvm;

public sealed partial class Vcpu
{
    /// <summary>Records a fatal exit and points the frame at the die trampoline (die).</summary>
    internal void Die(ref SignalContext64 context, string msg)
    {
        DieState.Message = msg;
        DieArchSetup(ref context, false);
    }

    internal void DieAndDumpExitReason(ref SignalContext64 context) => DieArchSetup(ref context, true);

    private void DieArchSetup(ref SignalContext64 context, bool dumpExitReason)
    {
        if (GetUserRegisters(ref DieState.GuestRegs) != Errno.NOERRNO)
        {
            throw new KvmThrowException(DieMessage);
        }
        ref UserRegs guestRegs = ref DieState.GuestRegs;
        if ((guestRegs.RFLAGS & R0.UserFlagsSet) == R0.UserFlagsSet)
        {
            ref PtraceRegs regs = ref CPU.Registers();
            context.Rax = regs.Rax;
            context.Rsp = regs.Rsp;
            context.Rbp = regs.Rbp;
        }
        else
        {
            context.Rax = guestRegs.RIP;
            context.Rsp = guestRegs.RSP;
            context.Rbp = guestRegs.RBP;
            context.Eflags = guestRegs.RFLAGS;
        }
        Kvm.PrintHex("FATAL: rip = "u8, guestRegs.RIP);
        Kvm.PrintHex("FATAL: rsp = "u8, guestRegs.RSP);
        Kvm.PrintHex("FATAL: rbp = "u8, guestRegs.RBP);
        Kvm.PrintHex("FATAL: rflags = "u8, guestRegs.RFLAGS);
        if (dumpExitReason)
        {
            context.R9 = context.Rip;
            context.Rip = Kvm.PanicRipCpuDie;
            context.R10 = RunData.ExitReason;
            context.R11 = RunData.Data(0);
            context.R12 = RunData.Data(1);
            context.R13 = RunData.Data(2);
            context.R14 = RunData.Data(3);
        }
        else
        {
            context.Rbx = Self;
            context.Rip = Kvm.DieTrampolineAddr;
        }
    }

    /// <summary>Copies the guest registers out and checks the exit (bluepillArchExit, archExitSanityCheck).</summary>
    internal void ArchExit(ref SignalContext64 context)
    {
        ref PtraceRegs regs = ref CPU.Registers();
        context.R8 = regs.R8;
        context.R9 = regs.R9;
        context.R10 = regs.R10;
        context.R11 = regs.R11;
        context.R12 = regs.R12;
        context.R13 = regs.R13;
        context.R14 = regs.R14;
        context.R15 = regs.R15;
        context.Rdi = regs.Rdi;
        context.Rsi = regs.Rsi;
        context.Rbp = regs.Rbp;
        context.Rbx = regs.Rbx;
        context.Rdx = regs.Rdx;
        context.Rax = regs.Rax;
        context.Rcx = regs.Rcx;
        context.Rsp = regs.Rsp;
        context.Rip = regs.Rip;
        context.Eflags = regs.Eflags;
        CPU.FloatingPointState().PrepForHostSigframe();
        context.Fpstate = FpStateAddress;
        ArchExitSanityCheck(ref context);
    }

    private void ArchExitSanityCheck(ref SignalContext64 context)
    {
        ulong kernelStartAddress = R0.KernelStartAddress;
        ulong faultAddr = CPU.FaultAddr();
        ulong vector = CPU.Vector();
        ref PtraceRegs regs = ref CPU.Registers();
        ulong rsp = regs.Rsp, rip = regs.Rip, rbp = regs.Rbp;
        if (rsp < kernelStartAddress && rip < kernelStartAddress && rbp < kernelStartAddress)
        {
            switch ((Vector)vector)
            {
                case Vector.PageFault:
                    if (faultAddr < kernelStartAddress)
                    {
                        return;
                    }
                    break;
                case Vector.DoubleFault:
                case Vector.GeneralProtectionFault:
                case Vector.InvalidOpcode:
                case Vector.MachineCheck:
                case Vector.VirtualizationException:
                    break;
                default:
                    return;
            }
        }
        Kvm.PrintHex("Vector    = "u8, vector);
        Kvm.PrintHex("FaultAddr = "u8, faultAddr);
        Kvm.PrintHex("rip       = "u8, rip);
        Kvm.PrintHex("rsp       = "u8, rsp);
        Kvm.PrintHex("rbp       = "u8, rbp);
        context.R9 = rip;
        context.Rip = Kvm.PanicRipExcCheck;
        context.R10 = vector;
        context.R11 = faultAddr;
    }
}

public static partial class Kvm
{
    internal const ulong PanicRipCpuDie = 0xabc;
    internal const ulong PanicRipExcCheck = 0xabd;

    /// <summary>The die trampoline (dieTrampolineAddr); the port has no guest code.</summary>
    internal static ulong DieTrampolineAddr;

    /// <summary>Every live vCPU by its handle, for frames that carry one (vCPUPtr).</summary>
    internal static readonly ConcurrentDictionary<ulong, Vcpu> VcpusBySelf = new();

    private const int KvmExitExceptionStr = 0, KvmExitIOStr = 1, KvmExitInternalErrorStr = 2, KvmExitHypercallStr = 3,
        KvmExitDebugStr = 4, KvmExitMMIOStr = 5, KvmExitShutdownStr = 6, KvmExitFailEntryStr = 7,
        KvmExitNoMemory = 8, KvmExitNoSpace = 9, KvmExitRunFailedStr = 10;

    private static readonly byte[][] PrintHexTitles =
    [
        "unexpected exception exit: "u8.ToArray(),
        "unexpected I/O exit: "u8.ToArray(),
        "unexpected internal_error exit: "u8.ToArray(),
        "unexpected hypercall exit: "u8.ToArray(),
        "unexpected debug exit: "u8.ToArray(),
        "unexpected MMIO exit: "u8.ToArray(),
        "unexpected shutdown exit: "u8.ToArray(),
        "unexpected fail_entry exit: "u8.ToArray(),
        "host out of memory"u8.ToArray(),
        "host out of MMU pages"u8.ToArray(),
        "unexpected KVM_RUN errno: "u8.ToArray(),
    ];

    /// <summary>Writes title and val in hex to stderr without allocating (printHex).</summary>
    internal static void PrintHex(ReadOnlySpan<byte> title, ulong val)
    {
        Span<byte> str = stackalloc byte[18];
        for (int i = 0; i < 16; i++)
        {
            str[16 - i] = (byte)"0123456789abcdef"[(int)(val & 0xf)];
            val >>= 4;
        }
        str[0] = (byte)' ';
        str[17] = (byte)'\n';
        Host.WriteStderr(title);
        Host.WriteStderr(str);
    }

    private static void BluepillDieCleanly(int exitReason)
    {
        Host.WriteStderr(PrintHexTitles[exitReason]);
        Host.ExitGroup(99);
    }

    private static void LogKVMExitReason(Vcpu c, int exitReason) => PrintHex(PrintHexTitles[exitReason], c.RunData.Data(0));

    /// <summary>Takes the vCPU and the thread's registers from the frame (bluepillArchEnter).</summary>
    private static Vcpu BluepillArchEnter(ref SignalContext64 context)
    {
        Vcpu c = VcpusBySelf[context.Rax];
        ref PtraceRegs regs = ref c.CPU.Registers();
        regs.R8 = context.R8;
        regs.R9 = context.R9;
        regs.R10 = context.R10;
        regs.R11 = context.R11;
        regs.R12 = context.R12;
        regs.R13 = context.R13;
        regs.R14 = context.R14;
        regs.R15 = context.R15;
        regs.Rdi = context.Rdi;
        regs.Rsi = context.Rsi;
        regs.Rbp = context.Rbp;
        regs.Rbx = context.Rbx;
        regs.Rdx = context.Rdx;
        regs.Rax = context.Rax;
        regs.Rcx = context.Rcx;
        regs.Rsp = context.Rsp;
        regs.Rip = context.Rip;
        regs.Eflags = context.Eflags;
        regs.Eflags &= ~R0.KernelFlagsClear;
        regs.Eflags |= R0.KernelFlagsSet;
        regs.Cs = R0.Kcode;
        regs.Ds = R0.Udata;
        regs.Es = R0.Udata;
        regs.Ss = R0.Kdata;
        return c;
    }

    private static void BluepillGuestExit(Vcpu c, ref SignalContext64 context)
    {
        c.AddGuestExit();
        c.ArchExit(ref context);
        uint user = c.LoadState() & Vcpu.StateUser;
        switch (c.SwapState(user))
        {
            case var s when s == (user | Vcpu.StateGuest):
                break;
            case var s when s == (user | Vcpu.StateGuest | Vcpu.StateWaiter):
                c.Notify();
                break;
            default:
                throw new KvmThrowException("invalid state");
        }
    }

    /// <summary>Injects the bounce interrupt (bluepillStopGuest).</summary>
    private static void BluepillStopGuest(Vcpu c)
    {
        Span<uint> bounce = [Bounce];
        Span<byte> arg = System.Runtime.InteropServices.MemoryMarshal.AsBytes(bounce);
        if (Host.IoctlBuf(c.Fd, KvmConst.KVM_INTERRUPT, arg) != Errno.NOERRNO)
        {
            throw new KvmThrowException("interrupt injection failed");
        }
        RunData run = c.RunData;
        run.RequestInterruptWindow = 0;
    }

    /// <summary>Delivers an NMI for a guest fault on host memory (bluepillSigBus).</summary>
    private static void BluepillSigBus(Vcpu c)
    {
        var events = new VcpuEvents();
        if (Host.IoctlBuf(c.Fd, KvmConst.KVM_GET_VCPU_EVENTS, KvmBytes.Of(ref events)) != Errno.NOERRNO)
        {
            throw new KvmThrowException("getting vCPU events failed");
        }
        if (events.InterruptShadow != 0)
        {
            events.InterruptShadow = 0;
            events.Flags |= KvmConst.KVM_VCPUEVENT_VALID_SHADOW;
            if (Host.IoctlBuf(c.Fd, KvmConst.KVM_SET_VCPU_EVENTS, KvmBytes.Of(ref events)) != Errno.NOERRNO)
            {
                throw new KvmThrowException("setting vCPU events failed");
            }
        }
        _ = Host.Ioctl(c.Fd, KvmConst.KVM_NMI, 0, out Errno errno);
        if (errno != Errno.NOERRNO)
        {
            throw new KvmThrowException("NMI injection failed");
        }
    }

    /// <summary>Reports whether the guest may take the bounce interrupt now (bluepillReadyStopGuest).</summary>
    private static bool BluepillReadyStopGuest(Vcpu c)
    {
        if (c.RunData.ReadyForInterruptInjection == 0)
        {
            return false;
        }
        if (c.RunData.IfFlag == 0)
        {
            throw new KvmThrowException("interrupts are disabled");
        }
        var uregs = new UserRegs();
        if (c.GetUserRegisters(ref uregs) != Errno.NOERRNO)
        {
            throw new KvmThrowException("failed to get user registers");
        }
        if (R0.IsKernelFlags(uregs.RFLAGS))
        {
            uregs.RFLAGS &= ~R0.KernelFlagsClear;
            if (c.SetUserRegisters(ref uregs) != Errno.NOERRNO)
            {
                throw new KvmThrowException("failed to set user registers");
            }
            return false;
        }
        return true;
    }

    /// <summary>Runs the vCPU of the frame until it exits to the host (bluepillHandler).</summary>
    internal static void BluepillHandler(ref UContext64 frame)
    {
        ref SignalContext64 context = ref frame.MContext;
        Vcpu c = BluepillArchEnter(ref context);
        switch (c.SwapState(Vcpu.StateGuest | Vcpu.StateUser))
        {
            case Vcpu.StateUser:
                break;
            case Vcpu.StateUser | Vcpu.StateWaiter:
                c.Notify();
                break;
            default:
                throw new KvmThrowException("invalid state");
        }
        while (true)
        {
            _ = Host.Ioctl(c.Fd, KvmConst.KVM_RUN, 0, out Errno errno);
            RunData run = c.RunData;
            if (errno == Errno.NOERRNO)
            {
            }
            else if (errno == Errno.EINTR)
            {
                ulong sig = Host.SigTimedWait(BounceSignalMask, out Errno werr);
                if (werr == Errno.EAGAIN)
                {
                    continue;
                }
                if (werr != Errno.NOERRNO)
                {
                    throw new KvmThrowException("error waiting for pending signal");
                }
                if (sig != BounceSignal)
                {
                    throw new KvmThrowException("unexpected signal");
                }
                if (BluepillReadyStopGuest(c))
                {
                    run.ExitReason = KvmConst.KVM_EXIT_IRQ_WINDOW_OPEN;
                }
                else
                {
                    run.RequestInterruptWindow = 1;
                    continue;
                }
            }
            else if (errno == Errno.EFAULT)
            {
                BluepillSigBus(c);
                continue;
            }
            else if (errno == Errno.ENOSYS)
            {
                throw new KvmThrowException("run failed: ENOSYS");
            }
            else if (errno == Errno.ENOMEM)
            {
                BluepillDieCleanly(KvmExitNoMemory);
            }
            else if (errno == Errno.ENOSPC)
            {
                BluepillDieCleanly(KvmExitNoSpace);
            }
            else
            {
                PrintHex(PrintHexTitles[KvmExitRunFailedStr], (ulong)(int)errno);
                throw new KvmThrowException("run failed");
            }
            switch (run.ExitReason)
            {
                case KvmConst.KVM_EXIT_EXCEPTION:
                    LogKVMExitReason(c, KvmExitExceptionStr);
                    c.Die(ref context, "exception");
                    return;
                case KvmConst.KVM_EXIT_IO:
                    LogKVMExitReason(c, KvmExitIOStr);
                    c.Die(ref context, "I/O");
                    return;
                case KvmConst.KVM_EXIT_INTERNAL_ERROR:
                    LogKVMExitReason(c, KvmExitInternalErrorStr);
                    break;
                case KvmConst.KVM_EXIT_HYPERCALL:
                    LogKVMExitReason(c, KvmExitHypercallStr);
                    c.Die(ref context, "hypercall");
                    return;
                case KvmConst.KVM_EXIT_DEBUG:
                    LogKVMExitReason(c, KvmExitDebugStr);
                    c.Die(ref context, "debug");
                    return;
                case KvmConst.KVM_EXIT_HLT:
                    BluepillGuestExit(c, ref context);
                    return;
                case KvmConst.KVM_EXIT_MMIO:
                    // getHypercallID: amd64 has no hypercalls.
                    LogKVMExitReason(c, KvmExitMMIOStr);
                    c.Die(ref context, "exit_mmio");
                    return;
                case KvmConst.KVM_EXIT_IRQ_WINDOW_OPEN:
                    BluepillStopGuest(c);
                    break;
                case KvmConst.KVM_EXIT_SHUTDOWN:
                    LogKVMExitReason(c, KvmExitShutdownStr);
                    c.Die(ref context, "shutdown");
                    return;
                case KvmConst.KVM_EXIT_FAIL_ENTRY:
                    LogKVMExitReason(c, KvmExitFailEntryStr);
                    c.DieAndDumpExitReason(ref context);
                    return;
                default:
                    // bluepillArchHandleExit.
                    c.DieAndDumpExitReason(ref context);
                    return;
            }
        }
    }
}
