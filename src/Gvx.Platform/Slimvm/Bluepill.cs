// Port of pkg/sentry/platform/slimvm/bluepill.go, bluepill_unsafe.go,
// bluepill_amd64.go, and bluepill_amd64_unsafe.go: the host side of the
// bluepill, which runs a vCPU with the run ioctl on behalf of a thread whose
// signal context it receives, and handles the exits.
//
// Go enters bluepillHandler from a signal frame built by its assembly; the
// port takes the frame as a UContext64. The frame's RAX holds the vCPU
// handle (Vcpu.Self), as Go's holds the vCPU address. The handler runs in a
// signal context, so it allocates nothing and reports fatal states with
// write(2) and exit_group(2), as Go does.

using System.Collections.Concurrent;
using Gvx.Errors;
using Gvx.Interop;
using PtraceRegs = Gvx.Abi.Amd64.PtraceRegs;
using R0 = Gvx.Ring0.Amd64.Ring0;
using SignalContext64 = Gvx.Sentry.Arch.Amd64.SignalContext64;
using UContext64 = Gvx.Sentry.Arch.Amd64.UContext64;
using Vector = Gvx.Ring0.Amd64.Vector;

namespace Gvx.Sentry.Platform.Slimvm;

public static partial class Slimvm
{
    /// <summary>The signal that bounces a vCPU (bounceSignal, SIGCHLD).</summary>
    internal const int BounceSignal = 17;

    /// <summary>The interrupt vector that returns to the kernel (bounce).</summary>
    internal const uint Bounce = (uint)Vector.VirtualizationException;

    /// <summary>The signal whose handler enters the bluepill (bluepillSignal, SIGSEGV).</summary>
    internal const int BluepillSignal = 11;

    /// <summary>The redpill system call number (redpillSyscall).</summary>
    internal const ulong RedpillSyscall = ulong.MaxValue;

    internal static int Pid => Host.Getpid();

    /// <summary>Every live vCPU by its handle, for frames that carry one (vCPUPtr).</summary>
    internal static readonly ConcurrentDictionary<ulong, Vcpu> VcpusBySelf = new();

    /// <summary>
    /// Memory that the ENOMEM path dirties to wake the host OOM killer
    /// (dummyBytes, nrDummyBytes). Go maps it in init; the port maps it on
    /// the first New.
    /// </summary>
    internal static nint DummyBytes;

    internal static int NrDummyBytes = 100 << 20;

    private static void SaveSignalHandler()
    {
        if (Host.ReplaceSignalHandler(BluepillSignal) is { } err)
        {
            throw new InvalidOperationException($"Unable to set handler for signal {BluepillSignal}: {err.Message}");
        }
    }

    /// <summary>Maps the OOM dummy memory once (bluepill_unsafe.go init).</summary>
    internal static void EnsureDummyBytes()
    {
        if (DummyBytes != 0 || !OperatingSystem.IsLinux())
        {
            return;
        }
        const int protRW = 3, mapAnonPrivate = 0x20 | 0x02;
        long r = Posix.Mmap(0, (ulong)NrDummyBytes, protRW, mapAnonPrivate, -1, 0);
        if (r > 0)
        {
            DummyBytes = (nint)r;
        }
    }

    private static ReadOnlySpan<byte> HexSyms => "0123456789abcdef"u8;

    /// <summary>Writes title and val in hex to stderr without allocating (printHex).</summary>
    private static void PrintHex(ReadOnlySpan<byte> title, ulong val)
    {
        Span<byte> str = stackalloc byte[19];
        str[0] = (byte)' ';
        for (int i = 0; i < 16; i++)
        {
            str[16 - i] = HexSyms[(int)(val & 0xf)];
            val >>= 4;
        }
        str[17] = (byte)'\n';
        Host.WriteStderr(title);
        Host.WriteStderr(str[..18]);
    }

    /// <summary>Reports a fatal state and exits the process (bluepillDieCleanly).</summary>
    private static void BluepillDieCleanly(ReadOnlySpan<byte> msg, ulong status)
    {
        Host.WriteStderr(msg);
        PrintHex("slimvm: fatal in bluepillHandler, status ="u8, status);
        Host.ExitGroup(99);
        throw new SlimvmThrowException("exit_group returned");
    }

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

    /// <summary>Copies the guest registers out to the frame (bluepillArchExit).</summary>
    private static void BluepillArchExit(Vcpu c, ref SignalContext64 context)
    {
        ref PtraceRegs regs = ref c.CPU.Registers();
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
        context.Fpstate = c.FpStateAddress;
    }

    /// <summary>Wakes the host OOM killer, then accounts the exit (the ENOMEM case of bluepillHandler).</summary>
    private static void BluepillOOM(Vcpu c)
    {
        if (DummyBytes == 0)
        {
            // Go indexes a nil dummyBytes when its init mmap failed.
            throw new IndexOutOfRangeException();
        }
        Span<byte> dummy = Posix.SpanAt(DummyBytes, NrDummyBytes);
        for (int i = 0; i < NrDummyBytes; i += 4096)
        {
            dummy[i] = 0xff;
        }
        const int madvDontneed = 4;
        if (Host.Madvise((ulong)DummyBytes, (ulong)NrDummyBytes, madvDontneed) is var e && e != Errno.NOERRNO)
        {
            BluepillDieCleanly("slimvm: OOM: failed to release dummy bytes\n"u8, (ulong)(int)e);
        }
        long now = Host.Gettimeofday(out Errno terr);
        if (terr != Errno.NOERRNO)
        {
            BluepillDieCleanly("slimvm: OOM: failed to get current time\n"u8, (ulong)(int)terr);
        }
        c.OOMCount++;
        long elapsed = now - c.OOMLastTS;
        if (elapsed > 60)
        {
            c.OOMCount = 1;
            c.OOMLastTS = now;
        }
        else if (c.OOMCount > 5)
        {
            BluepillDieCleanly("slimvm: OOM: ENOMEM happened more than 5 times on this vCPU in last minute\n"u8, (ulong)c.OOMCount);
        }
    }

    /// <summary>Runs the vCPU of the frame until it halts (bluepillHandler).</summary>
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
                BluepillDieCleanly("slimvm: invalid vCPU state in bluepillHandler\n"u8, c.LoadState());
                break;
        }
        while (true)
        {
            _ = Host.Ioctl(SlimvmFD, SlimvmConst.SLIMVM_RUN, c.ConfigAddress, out Errno errno);
            switch (errno)
            {
                case Errno.NOERRNO:
                    break;
                case Errno.EINTR:
                    // The module consumes and injects the bounce signal
                    // itself; other host signals just rerun the vCPU.
                    continue;
                case Errno.EFAULT:
                    // A fault the module cannot serve: inject an NMI, since
                    // the guest may run with interrupts disabled.
                    _ = Host.Ioctl(SlimvmFD, SlimvmConst.SLIMVM_NMI, c.ConfigAddress + SlimvmConfig.VcpuOffset, out Errno nerr);
                    if (nerr != Errno.NOERRNO)
                    {
                        BluepillDieCleanly("slimvm: NMI injection failed\n"u8, (ulong)(int)nerr);
                    }
                    continue;
                case Errno.ENOMEM:
                    BluepillOOM(c);
                    continue;
                default:
                    BluepillDieCleanly("slimvm: run ioctl failed\n"u8, (ulong)(int)errno);
                    break;
            }
            long status = c.Config.Status;
            switch (status)
            {
                case SlimvmConst.SLIMVM_EXIT_EXCEPTION:
                    BluepillDieCleanly("slimvm: unexpected exception exit\n"u8, (ulong)status);
                    break;
                case SlimvmConst.SLIMVM_EXIT_IO:
                    BluepillDieCleanly("slimvm: unexpected I/O exit\n"u8, (ulong)status);
                    break;
                case SlimvmConst.SLIMVM_EXIT_INTERNAL_ERROR:
                    // Failed emulation; rerun.
                    break;
                case SlimvmConst.SLIMVM_EXIT_HYPERCALL:
                    BluepillDieCleanly("slimvm: unexpected hypercall exit\n"u8, (ulong)status);
                    break;
                case SlimvmConst.SLIMVM_EXIT_DEBUG:
                    BluepillDieCleanly("slimvm: unexpected debug exit\n"u8, (ulong)status);
                    break;
                case SlimvmConst.SLIMVM_EXIT_HLT:
                {
                    c.AddGuestExit();
                    BluepillArchExit(c, ref context);
                    uint user = c.LoadState() & Vcpu.StateUser;
                    uint prev = c.SwapState(user);
                    if (prev == (user | Vcpu.StateGuest | Vcpu.StateWaiter))
                    {
                        c.Notify();
                    }
                    else if (prev != (user | Vcpu.StateGuest))
                    {
                        BluepillDieCleanly("slimvm: invalid vCPU state in bluepillHandler\n"u8, c.LoadState());
                    }
                    return;
                }
                case SlimvmConst.SLIMVM_EXIT_MMIO:
                    BluepillDieCleanly("slimvm: VM exit MMIO, maybe a physical address is out of range\n"u8, (ulong)status);
                    break;
                case SlimvmConst.SLIMVM_EXIT_SHUTDOWN:
                    BluepillDieCleanly("slimvm: unexpected shutdown exit\n"u8, (ulong)status);
                    break;
                case SlimvmConst.SLIMVM_EXIT_FAIL_ENTRY:
                    BluepillDieCleanly("slimvm: VM entry failed\n"u8, (ulong)status);
                    break;
                case SlimvmConst.SLIMVM_EXIT_INTR:
                    break;
                case SlimvmConst.SLIMVM_EXIT_MSR_WRITE:
                    BluepillDieCleanly("slimvm: write msr failed\n"u8, (ulong)status);
                    break;
                default:
                    BluepillDieCleanly("slimvm: unknown VM exit status\n"u8, (ulong)status);
                    break;
            }
        }
    }
}
