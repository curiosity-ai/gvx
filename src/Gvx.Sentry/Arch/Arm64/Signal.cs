// Port of pkg/sentry/arch/signal_arm64.go and signal_arm64_fpsimd_xplat.go.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using ArchKind = Gvx.Sentry.Arch.Arch;
using ArchStack = Gvx.Sentry.Arch.Stack;
using FeatureSet = Gvx.Cpuid.Arm64.FeatureSet;
using FpuPkg = Gvx.Sentry.Arch.Fpu.Arm64.Fpu;
using FpuState = Gvx.Sentry.Arch.Fpu.Arm64.State;

namespace Gvx.Sentry.Arch.Arm64;

/// <summary>A record header in the signal frame reserved area (Go <c>arch.aarch64Ctx</c>).</summary>
[StructLayout(LayoutKind.Explicit, Size = 8)]
public struct Aarch64Ctx
{
    [FieldOffset(0)] public uint Magic;
    [FieldOffset(4)] public uint Size;
}

/// <summary>
/// Equivalent to struct fpsimd_context on arm64 (Go <c>arch.FpsimdContext</c>).
/// Vregs holds V0 to V31 as pairs of 64-bit halves.
/// </summary>
[StructLayout(LayoutKind.Explicit, Size = 528)]
public struct FpsimdContext
{
    [FieldOffset(0)] public Aarch64Ctx Head;
    [FieldOffset(8)] public uint Fpsr;
    [FieldOffset(12)] public uint Fpcr;
    [FieldOffset(16)] public Array64<ulong> Vregs;
}

/// <summary>Equivalent to struct sigcontext on arm64 (Go <c>arch.SignalContext64</c>).</summary>
[StructLayout(LayoutKind.Explicit, Size = 816)]
public struct SignalContext64
{
    [FieldOffset(0)] public ulong FaultAddr;
    [FieldOffset(8)] public Array31<ulong> Regs;
    [FieldOffset(256)] public ulong Sp;
    [FieldOffset(264)] public ulong Pc;
    [FieldOffset(272)] public ulong Pstate;

    // Bytes 280 to 287 pad the reserved area to 16-byte alignment.
    [FieldOffset(288)] public FpsimdContext Fpsimd64;
}

/// <summary>Equivalent to struct ucontext on arm64 (Go <c>arch.UContext64</c>).</summary>
[StructLayout(LayoutKind.Explicit, Size = 992)]
public struct UContext64
{
    [FieldOffset(0)] public ulong Flags;
    [FieldOffset(8)] public ulong Link;
    [FieldOffset(16)] public SignalStack Stack;
    [FieldOffset(40)] public SignalSet Sigset;

    // Bytes 48 to 167 extend Sigset to glibc's 1024-bit sigset_t; bytes 168
    // to 175 align MContext to 16 bytes.
    [FieldOffset(176)] public SignalContext64 MContext;
}

public sealed partial class Context64
{
    /// <summary>The magic of the first record in the reserved area (FPSIMD_MAGIC).</summary>
    internal const uint FpsimdMagic = 0x46508001;

    /// <summary>The size of struct fpsimd_context.</summary>
    internal const uint FpsimdContextSize = 0x210;

    /// <summary>The magic of struct esr_context.</summary>
    internal const uint EsrMagic = 0x45535201;

    /// <summary>The size of struct esr_context.</summary>
    internal const uint EsrContextSize = 16;

    /// <summary>The records after the fpsimd record: an esr_context slot, or the end marker and padding.</summary>
    internal const int SigFrameTrailerSize = (int)EsrContextSize + 16;

    /// <summary>The si_code of a fault on a mapped page with the wrong permission.</summary>
    internal const int SegvAccerr = 2;

    // Fields of the ESR_EL1 value that Linux reports to a handler.
    internal const int EsrECShift = 26;
    internal const ulong EsrECIABTLow = 0x20;
    internal const ulong EsrECDABTLow = 0x24;
    internal const ulong EsrIL = 1UL << 25;
    internal const ulong EsrWnR = 1UL << 6;
    internal const ulong EsrDFSCTrans = 0x07;
    internal const ulong EsrDFSCPerm = 0x0f;

    /// <summary>sizeof(siginfo).</summary>
    private const int SigInfoSize = 128;

    /// <summary>
    /// Prepares the context to run a signal handler: builds the ucontext, the
    /// record trailer, and the siginfo on st, points the registers at the
    /// handler, saves the FP state for sigreturn, and gives the handler a
    /// clean FP state. info is adjusted for user space.
    /// </summary>
    /// <remarks>Allocates the handler's FP state, as Go does.</remarks>
    public Errno SignalSetup(ArchStack st, in SigAction act, ref SignalInfo info, in SignalStack alt, SignalSet sigset, FeatureSet featureSet)
    {
        Addr sp = st.Bottom;

        // Build the ucontext now since its size is needed.
        UContext64 uc = default;
        uc.Stack = alt;
        uc.MContext.Regs = Regs.Regs;
        uc.MContext.Sp = Regs.Sp;
        uc.MContext.Pc = Regs.Pc;
        uc.MContext.Pstate = Regs.Pstate;
        uc.Sigset = sigset;
        if (info.Signo == Linux.SIGSEGV || info.Signo == Linux.SIGBUS)
        {
            uc.MContext.FaultAddr = info.Addr();
        }
        FpStateToSignalFrame(ref uc.MContext.Fpsimd64);

        int ucSize = Unsafe.SizeOf<UContext64>();
        bool haveESR = FaultESR(in info, out ulong esr);
        Span<byte> trailer = stackalloc byte[SigFrameTrailerSize];
        SignalFrameTrailer(esr, haveESR, trailer);

        // The frame holds the ucontext, the trailer, and the siginfo. R30
        // holds the restorer address.
        int frameSize = ucSize + trailer.Length + SigInfoSize;
        Addr frameBottom = (sp - (ulong)frameSize) & ~15UL;
        sp = frameBottom + (ulong)frameSize;
        st.Bottom = sp;

        // A frame that leaves the signal stack forces the default handler.
        if ((act.Flags & Linux.SA_ONSTACK) != 0 && alt.IsEnabled() && !alt.Contains(frameBottom))
        {
            return Errno.EFAULT;
        }

        info.FixSignalCodeForUser();

        // The trailer sits between the ucontext and the siginfo, so it
        // continues the reserved area of the ucontext.
        Errno err = st.CopyOut(ArchStack.StackBottomMagic, in info, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Addr infoAddr = st.Bottom;
        err = st.CopyOutBytes(ArchStack.StackBottomMagic, trailer, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = st.CopyOut(ArchStack.StackBottomMagic, in uc, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Addr ucAddr = st.Bottom;

        // Set up registers.
        Regs.Sp = st.Bottom.Value;
        Regs.Pc = act.Handler;
        Regs.Regs[0] = (ulong)(long)info.Signo;
        Regs.Regs[1] = infoAddr.Value;
        Regs.Regs[2] = ucAddr.Value;
        Regs.Regs[30] = act.Restorer;

        // Save the thread's FP state; the handler gets a clean one.
        sigFPState.Add(fpState);
        fpState = FpuPkg.NewState();
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Restores the context after a signal handler returns. Registers and
    /// the FP registers come from the frame, as in Linux, so a handler that
    /// edits the frame changes them.
    /// </summary>
    public Errno SignalRestore(ArchStack st, bool rt, FeatureSet featureSet, out SignalSet sigset, out SignalStack stack)
    {
        sigset = default;
        stack = default;

        UContext64 uc = default;
        Errno err = st.CopyIn(ArchStack.StackBottomMagic, ref uc, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        st.Bottom += SigFrameTrailerSize;
        SignalInfo info = default;
        err = st.CopyIn(ArchStack.StackBottomMagic, ref info, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        // Restore registers.
        Regs.Regs = uc.MContext.Regs;
        Regs.Pc = uc.MContext.Pc;
        Regs.Sp = uc.MContext.Sp;
        Regs.Pstate = uc.MContext.Pstate;

        if (!Regs.ValidRegs())
        {
            return Errno.EFAULT;
        }

        int l = sigFPState.Count;
        if (l > 0)
        {
            fpState = sigFPState[l - 1];
            FpStateFromSignalFrame(fpState, in uc.MContext.Fpsimd64);
            sigFPState.RemoveAt(l - 1);
        }
        else
        {
            // sigreturn calls are unbalanced with handler entries. This is
            // not expected, so do nothing fancy with the FP state.
            WarnNoFPState();
            return Errno.EFAULT;
        }

        sigset = uc.Sigset;
        stack = uc.Stack;
        return Errno.NOERRNO;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void WarnNoFPState() => Log.Warningf($"sigreturn unable to restore application fpstate");

    /// <summary>
    /// Returns the ESR_EL1 value of the recorded fault of a SIGSEGV or
    /// SIGBUS, or false. Always clears the recorded access.
    /// </summary>
    internal bool FaultESR(in SignalInfo info, out ulong esr)
    {
        esr = 0;
        AccessType at = _pendingFaultAccess;
        _pendingFaultAccess = default;
        if (!at.Any() || (info.Signo != Linux.SIGSEGV && info.Signo != Linux.SIGBUS))
        {
            return false;
        }
        esr = EsrIL;
        if (at.Execute)
        {
            esr |= EsrECIABTLow << EsrECShift;
        }
        else if (at.Write)
        {
            esr |= EsrECDABTLow << EsrECShift | EsrWnR;
        }
        else
        {
            esr |= EsrECDABTLow << EsrECShift;
        }
        if (info.Code == SegvAccerr)
        {
            esr |= EsrDFSCPerm;
        }
        else
        {
            esr |= EsrDFSCTrans;
        }
        return true;
    }

    /// <summary>
    /// Writes the records that follow the fpsimd record: the esr_context when
    /// haveESR, then the end marker (eight zero bytes). A handler walks the
    /// records until it finds the end marker.
    /// </summary>
    internal static void SignalFrameTrailer(ulong esr, bool haveESR, Span<byte> trailer)
    {
        trailer.Clear();
        if (haveESR)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(trailer, EsrMagic);
            BinaryPrimitives.WriteUInt32LittleEndian(trailer[4..], EsrContextSize);
            BinaryPrimitives.WriteUInt64LittleEndian(trailer[8..], esr);
        }
    }

    /// <summary>
    /// Writes the FP registers and the record header into the reserved area
    /// of a signal frame. fpu.State holds the record body without the header.
    /// </summary>
    internal void FpStateToSignalFrame(ref FpsimdContext frame)
    {
        ReadOnlySpan<byte> s = fpState.Bytes;
        frame.Head = new Aarch64Ctx { Magic = FpsimdMagic, Size = FpsimdContextSize };
        if (s.Length < ArchKind.FPSIMDBodySize)
        {
            return;
        }
        frame.Fpsr = BinaryPrimitives.ReadUInt32LittleEndian(s[ArchKind.FPSIMDOffFPSR..]);
        frame.Fpcr = BinaryPrimitives.ReadUInt32LittleEndian(s[ArchKind.FPSIMDOffFPCR..]);
        s.Slice(ArchKind.FPSIMDOffV, 64 * 8).CopyTo(MemoryMarshal.AsBytes((Span<ulong>)frame.Vregs));
    }

    /// <summary>
    /// Reads the FP registers from the reserved area of a signal frame into
    /// state. Keeps state unchanged when the frame has no valid fpsimd record,
    /// as Linux ignores such a frame.
    /// </summary>
    internal static void FpStateFromSignalFrame(FpuState state, in FpsimdContext frame)
    {
        Span<byte> s = state.Bytes;
        if (frame.Head.Magic != FpsimdMagic || frame.Head.Size != FpsimdContextSize || s.Length < ArchKind.FPSIMDBodySize)
        {
            return;
        }
        BinaryPrimitives.WriteUInt32LittleEndian(s[ArchKind.FPSIMDOffFPSR..], frame.Fpsr);
        BinaryPrimitives.WriteUInt32LittleEndian(s[ArchKind.FPSIMDOffFPCR..], frame.Fpcr);
        MemoryMarshal.AsBytes((ReadOnlySpan<ulong>)frame.Vregs).CopyTo(s[ArchKind.FPSIMDOffV..]);
    }
}
