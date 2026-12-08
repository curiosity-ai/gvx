// Port of pkg/sentry/arch/signal_amd64.go and signal_amd64_fault_xplat.go.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Cpuid.Amd64;
using Gvx.Errors;
using Gvx.Marshalling;
using ArchStack = Gvx.Sentry.Arch.Stack;
using FpuPkg = Gvx.Sentry.Arch.Fpu.Amd64.Fpu;

namespace Gvx.Sentry.Arch.Amd64;

/// <summary>Equivalent to struct sigcontext on amd64 (Go <c>arch.SignalContext64</c>).</summary>
[StructLayout(LayoutKind.Explicit, Size = 256)]
public struct SignalContext64
{
    [FieldOffset(0)] public ulong R8;
    [FieldOffset(8)] public ulong R9;
    [FieldOffset(16)] public ulong R10;
    [FieldOffset(24)] public ulong R11;
    [FieldOffset(32)] public ulong R12;
    [FieldOffset(40)] public ulong R13;
    [FieldOffset(48)] public ulong R14;
    [FieldOffset(56)] public ulong R15;
    [FieldOffset(64)] public ulong Rdi;
    [FieldOffset(72)] public ulong Rsi;
    [FieldOffset(80)] public ulong Rbp;
    [FieldOffset(88)] public ulong Rbx;
    [FieldOffset(96)] public ulong Rdx;
    [FieldOffset(104)] public ulong Rax;
    [FieldOffset(112)] public ulong Rcx;
    [FieldOffset(120)] public ulong Rsp;
    [FieldOffset(128)] public ulong Rip;
    [FieldOffset(136)] public ulong Eflags;
    [FieldOffset(144)] public ushort Cs;

    /// <summary>Always 0 on amd64.</summary>
    [FieldOffset(146)] public ushort Gs;

    /// <summary>Always 0 on amd64.</summary>
    [FieldOffset(148)] public ushort Fs;

    /// <summary>Restored only with _UC_STRICT_RESTORE_SS, which the sentry does not support.</summary>
    [FieldOffset(150)] public ushort Ss;
    [FieldOffset(152)] public ulong Err;
    [FieldOffset(160)] public ulong Trapno;
    [FieldOffset(168)] public SignalSet Oldmask;
    [FieldOffset(176)] public ulong Cr2;

    /// <summary>The address of a struct _fpstate.</summary>
    [FieldOffset(184)] public ulong Fpstate;
    [FieldOffset(192)] public Array8<ulong> Reserved;
}

/// <summary>Equivalent to ucontext_t on 64-bit x86 (Go <c>arch.UContext64</c>).</summary>
[StructLayout(LayoutKind.Explicit, Size = 304)]
public struct UContext64
{
    [FieldOffset(0)] public ulong Flags;
    [FieldOffset(8)] public ulong Link;
    [FieldOffset(16)] public SignalStack Stack;
    [FieldOffset(40)] public SignalContext64 MContext;
    [FieldOffset(296)] public SignalSet Sigset;
}

public sealed partial class Context64
{
    // Flags for UContext64.Flags.
    internal const ulong UC_FP_XSTATE = 1;
    internal const ulong UC_SIGCONTEXT_SS = 2;
    internal const ulong UC_STRICT_RESTORE_SS = 4;

    /// <summary>The trap number of a page fault.</summary>
    internal const ulong X86TrapPageFault = 14;

    /// <summary>The si_code of a fault on a mapped page with the wrong permission.</summary>
    internal const int SegvAccerr = 2;

    /// <summary>sizeof(siginfo).</summary>
    private const int SigInfoSize = 128;

    /// <summary>
    /// Prepares the context to run a signal handler: builds the FP state,
    /// ucontext, siginfo, and restorer frame on st as Linux
    /// arch/x86/kernel/signal.c:__setup_rt_frame does, and points the
    /// registers at the handler. info is adjusted for user space.
    /// </summary>
    public Errno SignalSetup(Stack st, in SigAction act, ref SignalInfo info, in SignalStack alt, SignalSet sigset, FeatureSet featureSet)
    {
        // The 128 bytes below %rsp are the red zone, unless the frame starts
        // at the top of the signal stack, where no frame follows.
        Addr sp = st.Bottom;
        if (!(alt.IsEnabled() && sp == alt.Top()))
        {
            sp -= 128;
        }

        // Allocate space for floating point state on the stack.
        ulong fpAlign = featureSet.ExtendedStateSize().Align;
        Span<byte> fp = fpState.Slice();
        int fpSize = fp.Length + FpuPkg.FP_XSTATE_MAGIC2_SIZE;
        Addr fpStart = (sp - (ulong)fpSize) & ~(fpAlign - 1);

        // Build the ucontext now since its size is needed.
        UContext64 uc = default;
        // No _UC_STRICT_RESTORE_SS: SS changes are not allowed.
        uc.Flags = UC_SIGCONTEXT_SS;
        uc.Stack = alt;
        uc.MContext.R8 = Regs.R8;
        uc.MContext.R9 = Regs.R9;
        uc.MContext.R10 = Regs.R10;
        uc.MContext.R11 = Regs.R11;
        uc.MContext.R12 = Regs.R12;
        uc.MContext.R13 = Regs.R13;
        uc.MContext.R14 = Regs.R14;
        uc.MContext.R15 = Regs.R15;
        uc.MContext.Rdi = Regs.Rdi;
        uc.MContext.Rsi = Regs.Rsi;
        uc.MContext.Rbp = Regs.Rbp;
        uc.MContext.Rbx = Regs.Rbx;
        uc.MContext.Rdx = Regs.Rdx;
        uc.MContext.Rax = Regs.Rax;
        uc.MContext.Rcx = Regs.Rcx;
        uc.MContext.Rsp = Regs.Rsp;
        uc.MContext.Rip = Regs.Rip;
        uc.MContext.Eflags = Regs.Eflags;
        uc.MContext.Cs = (ushort)Regs.Cs;
        uc.MContext.Ss = (ushort)Regs.Ss;
        uc.MContext.Oldmask = sigset;
        uc.MContext.Fpstate = fpStart.Value;
        uc.Sigset = sigset;
        if (featureSet.UseXsave())
        {
            uc.Flags |= UC_FP_XSTATE;
        }

        // CR2 is the fault address of SIGSEGV and SIGBUS; a fault that the
        // task recorded also sets Trapno and Err.
        if (info.Signo == Linux.SIGSEGV || info.Signo == Linux.SIGBUS)
        {
            uc.MContext.Cr2 = info.Addr();
        }
        SetFaultInSignalContext(ref uc.MContext, in info);

        // (%rsp+8) must be a multiple of 16 at the handler entry. The frame
        // holds the restorer address, the ucontext, and the siginfo.
        int ucSize = Unsafe.SizeOf<UContext64>();
        int frameSize = (int)st.Arch.Width() + ucSize + SigInfoSize;
        Addr frameStart = ((fpStart - (ulong)frameSize) & ~15UL) - 8;
        Addr frameEnd = frameStart + (ulong)frameSize;

        // A frame that leaves the signal stack forces the default handler.
        if ((act.Flags & Linux.SA_ONSTACK) != 0 && alt.IsEnabled() && !alt.Contains(frameStart))
        {
            return Errno.EFAULT;
        }

        // Set up the FP state as Linux
        // arch/x86/kernel/fpu/signal.c:copy_fpstate_to_sigframe() does.
        Errno err = st.IO.CopyOut(Context.Background(), fpStart, fp[..FpuPkg.FP_SW_FRAME_OFFSET], default, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var fpsw = new Fpu.Amd64.FPSoftwareFrame
        {
            Magic1 = FpuPkg.FP_XSTATE_MAGIC1,
            ExtendedSize = (uint)fpSize,
            Xfeatures = FpuPkg.XFEATURE_MASK_FPSSE | featureSet.ValidXCR0Mask(),
            XstateSize = (uint)fpSize - FpuPkg.FP_XSTATE_MAGIC2_SIZE,
        };
        st.Bottom = fpStart + 512;
        err = st.CopyOut(ArchStack.StackBottomMagic, in fpsw, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (fp.Length > 512)
        {
            err = st.IO.CopyOut(Context.Background(), fpStart + 512, fp[512..], default, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        st.Bottom = fpStart + (ulong)fpSize;
        err = st.CopyOut(ArchStack.StackBottomMagic, FpuPkg.FP_XSTATE_MAGIC2, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        info.FixSignalCodeForUser();

        // Set up the stack frame.
        st.Bottom = frameEnd;
        err = st.CopyOut(ArchStack.StackBottomMagic, in info, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Addr infoAddr = st.Bottom;
        err = st.CopyOut(ArchStack.StackBottomMagic, in uc, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Addr ucAddr = st.Bottom;
        if ((act.Flags & Linux.SA_RESTORER) != 0)
        {
            // Push the restorer return address; it is never popped.
            err = st.CopyOut(ArchStack.StackBottomMagic, act.Restorer, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        else
        {
            // amd64 requires a restorer.
            return Errno.EFAULT;
        }

        // Set up registers.
        Regs.Rip = act.Handler;
        Regs.Rsp = st.Bottom.Value;
        Regs.Rdi = (ulong)(long)info.Signo;
        Regs.Rsi = infoAddr.Value;
        Regs.Rdx = ucAddr.Value;
        Regs.Rax = 0;
        Regs.Eflags &= ~(EflagsDF | EflagsRF | EflagsTF);
        Regs.Ds = UserDS;
        Regs.Es = UserDS;
        Regs.Cs = UserCS;
        Regs.Ss = UserDS;

        // Clear floating point registers.
        fpState.Reset();

        return Errno.NOERRNO;
    }

    /// <summary>
    /// Restores the context after a signal handler returns, as Linux
    /// sys_rt_sigreturn does. Returns the signal mask and the alternate
    /// stack from the frame at st.
    /// </summary>
    public Errno SignalRestore(Stack st, bool rt, FeatureSet featureSet, out SignalSet sigset, out SignalStack stack)
    {
        sigset = default;
        stack = default;

        // Copy in the stack frame.
        UContext64 uc = default;
        Errno err = st.CopyIn(ArchStack.StackBottomMagic, ref uc, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        SignalInfo info = default;
        err = st.CopyIn(ArchStack.StackBottomMagic, ref info, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        // Restore registers.
        Regs.R8 = uc.MContext.R8;
        Regs.R9 = uc.MContext.R9;
        Regs.R10 = uc.MContext.R10;
        Regs.R11 = uc.MContext.R11;
        Regs.R12 = uc.MContext.R12;
        Regs.R13 = uc.MContext.R13;
        Regs.R14 = uc.MContext.R14;
        Regs.R15 = uc.MContext.R15;
        Regs.Rdi = uc.MContext.Rdi;
        Regs.Rsi = uc.MContext.Rsi;
        Regs.Rbp = uc.MContext.Rbp;
        Regs.Rbx = uc.MContext.Rbx;
        Regs.Rdx = uc.MContext.Rdx;
        Regs.Rax = uc.MContext.Rax;
        Regs.Rcx = uc.MContext.Rcx;
        Regs.Rsp = uc.MContext.Rsp;
        Regs.Rip = uc.MContext.Rip;
        Regs.Eflags = (Regs.Eflags & ~EflagsRestorable) | (uc.MContext.Eflags & EflagsRestorable);
        Regs.Cs = (ulong)uc.MContext.Cs | 3;
        // _UC_STRICT_RESTORE_SS is not supported.
        Regs.Orig_rax = ulong.MaxValue;

        // Restore floating point state as Linux
        // arch/x86/kernel/fpu/signal.c:fpu__restore_sig() does.
        if (uc.MContext.Fpstate == 0)
        {
            fpState.Reset();
        }
        else
        {
            Fpu.Amd64.FPSoftwareFrame fpsw = default;
            st.Bottom = uc.MContext.Fpstate + FpuPkg.FP_SW_FRAME_OFFSET;
            err = st.CopyIn(ArchStack.StackBottomMagic, ref fpsw, out _);
            if (err != Errno.NOERRNO)
            {
                fpState.Reset();
                return err;
            }
            if (fpsw.Magic1 != FpuPkg.FP_XSTATE_MAGIC1 ||
                fpsw.XstateSize < FpuPkg.FXSAVE_AREA_SIZE ||
                fpsw.XstateSize > fpsw.ExtendedSize)
            {
                fpState.Reset();
                return Errno.EFAULT;
            }

            Span<byte> fp = fpState.Slice();
            uint fpSize = fpsw.XstateSize;
            if ((int)fpSize < fp.Length)
            {
                // The frame FPU state is smaller than expected. This can
                // happen after save and restore.
                fpState.Reset();
                fp = fp[..(int)fpSize];
            }

            err = st.IO.CopyIn(Context.Background(), uc.MContext.Fpstate, fp, default, out _);
            if (err != Errno.NOERRNO)
            {
                fpState.Reset();
                return err;
            }
            if (fpState.SanitizeUser(featureSet) is { } serr)
            {
                WarnSanitize(serr);
                fpState.Reset();
                return Errno.EFAULT;
            }
        }

        sigset = uc.Sigset;
        stack = uc.Stack;
        return Errno.NOERRNO;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void WarnSanitize(Exception e) => Log.Warningf($"fpu.State.SanitizeUser returned error: {e.Message}");

    /// <summary>
    /// Fills Trapno and Err of sc from the recorded fault of a SIGSEGV or
    /// SIGBUS, and always clears the recorded access.
    /// </summary>
    private void SetFaultInSignalContext(ref SignalContext64 sc, in SignalInfo info)
    {
        AccessType at = _pendingFaultAccess;
        _pendingFaultAccess = default;
        if (!at.Any() || (info.Signo != Linux.SIGSEGV && info.Signo != Linux.SIGBUS))
        {
            return;
        }
        sc.Trapno = X86TrapPageFault;
        // Only SIGSEGV with SEGV_ACCERR has a mapped page. A SIGBUS fault,
        // such as a read past the end of a file, finds no page.
        sc.Err = PageFaultErrorCode(at, info.Signo == Linux.SIGSEGV && info.Code == SegvAccerr);
    }

    /// <summary>
    /// The error code of a user-mode page fault. present is true when the
    /// page is mapped and the access violates its permission (Linux
    /// arch/x86/mm/fault.c).
    /// </summary>
    internal static ulong PageFaultErrorCode(AccessType at, bool present)
    {
        ulong code = Linux.Amd64.X86_PF_USER;
        if (present)
        {
            code |= Linux.Amd64.X86_PF_PROT;
        }
        if (at.Execute)
        {
            code |= Linux.Amd64.X86_PF_INSTR;
        }
        else if (at.Write)
        {
            code |= Linux.Amd64.X86_PF_WRITE;
        }
        return code;
    }
}
