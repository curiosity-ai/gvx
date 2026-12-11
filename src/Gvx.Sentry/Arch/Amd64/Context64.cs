// Port of pkg/sentry/arch/arch_x86.go, arch_x86_impl.go, arch_state_x86.go,
// arch_amd64.go, and syscalls_amd64.go.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Abi.Amd64;
using Gvx.Cpuid.Amd64;
using Gvx.Errors;
using Gvx.Io;
using Gvx.Marshalling;
using Gvx.Sentry.Limits;
using ArchKind = Gvx.Sentry.Arch.Arch;
using FpuState = Gvx.Sentry.Arch.Fpu.Amd64.State;
using FpuPkg = Gvx.Sentry.Arch.Fpu.Amd64.Fpu;
using LimitsPkg = Gvx.Sentry.Limits.Limits;

namespace Gvx.Sentry.Arch.Amd64;

/// <summary>
/// The architecture state of an x86 thread: registers and FP state (Go
/// <c>arch.State</c> on amd64). Go's <c>Registers</c> embeds
/// linux.PtraceRegs and adds nothing, so <see cref="Regs"/> is a PtraceRegs.
/// </summary>
public partial class State
{
    /// <summary>The system registers.</summary>
    public PtraceRegs Regs;

    /// <summary>The floating point state.</summary>
    internal FpuState fpState;

    /// <summary>The EFLAGS bits that ptrace(PTRACE_SETREGS) may change (Linux FLAG_MASK).</summary>
    internal const ulong EflagsPtraceMutable = Context64.EflagsCF | Context64.EflagsPF | Context64.EflagsAF | Context64.EflagsZF |
        Context64.EflagsSF | Context64.EflagsTF | Context64.EflagsDF | Context64.EflagsOF | Context64.EflagsRF |
        Context64.EflagsAC | Context64.EflagsNT;

    /// <summary>The EFLAGS bits that sigreturn may change (Linux FIX_EFLAGS).</summary>
    internal const ulong EflagsRestorable = Context64.EflagsAC | Context64.EflagsOF | Context64.EflagsDF | Context64.EflagsTF |
        Context64.EflagsSF | Context64.EflagsZF | Context64.EflagsAF | Context64.EflagsPF | Context64.EflagsCF |
        Context64.EflagsRF;

    internal const ulong FsTlsSel = 0x63;
    internal const ulong GsTlsSel = 0x6b;

    /// <summary>The size of struct user_regs_struct.</summary>
    internal static readonly int PtraceRegistersSize = Marshaller.SizeBytes<PtraceRegs>();

    /// <summary>Returns an identical copy of the state.</summary>
    public State Fork() => new() { Regs = Regs, fpState = fpState.Fork() };

    /// <summary>A protobuf of the system registers (Go <c>State.Proto</c>, arch_x86.go).</summary>
    public Gvx.Sentry.Arch.Proto.Registers ToProto() => new()
    {
        Amd64 = new Gvx.Sentry.Arch.Proto.AMD64Registers
        {
            Rax = Regs.Rax,
            Rbx = Regs.Rbx,
            Rcx = Regs.Rcx,
            Rdx = Regs.Rdx,
            Rsi = Regs.Rsi,
            Rdi = Regs.Rdi,
            Rsp = Regs.Rsp,
            Rbp = Regs.Rbp,
            R8 = Regs.R8,
            R9 = Regs.R9,
            R10 = Regs.R10,
            R11 = Regs.R11,
            R12 = Regs.R12,
            R13 = Regs.R13,
            R14 = Regs.R14,
            R15 = Regs.R15,
            Rip = Regs.Rip,
            Rflags = Regs.Eflags,
            OrigRax = Regs.Orig_rax,
            Cs = Regs.Cs,
            Ds = Regs.Ds,
            Es = Regs.Es,
            Fs = Regs.Fs,
            Gs = Regs.Gs,
            Ss = Regs.Ss,
            FsBase = Regs.Fs_base,
            GsBase = Regs.Gs_base,
        },
    };

    /// <summary>Returns this state (Go <c>StateData</c>).</summary>
    public State StateData() => this;

    /// <summary>Reports whether the trap flag is set.</summary>
    public bool SingleStep() => (Regs.Eflags & Context64.X86TrapFlag) != 0;

    /// <summary>Sets the trap flag.</summary>
    public void SetSingleStep() => Regs.Eflags |= Context64.X86TrapFlag;

    /// <summary>Clears the trap flag.</summary>
    public void ClearSingleStep() => Regs.Eflags &= ~Context64.X86TrapFlag;

    /// <summary>Returns every register by name.</summary>
    public Dictionary<string, ulong> RegisterMap() => new()
    {
        ["R15"] = Regs.R15,
        ["R14"] = Regs.R14,
        ["R13"] = Regs.R13,
        ["R12"] = Regs.R12,
        ["Rbp"] = Regs.Rbp,
        ["Rbx"] = Regs.Rbx,
        ["R11"] = Regs.R11,
        ["R10"] = Regs.R10,
        ["R9"] = Regs.R9,
        ["R8"] = Regs.R8,
        ["Rax"] = Regs.Rax,
        ["Rcx"] = Regs.Rcx,
        ["Rdx"] = Regs.Rdx,
        ["Rsi"] = Regs.Rsi,
        ["Rdi"] = Regs.Rdi,
        ["Orig_rax"] = Regs.Orig_rax,
        ["Rip"] = Regs.Rip,
        ["Cs"] = Regs.Cs,
        ["Eflags"] = Regs.Eflags,
        ["Rsp"] = Regs.Rsp,
        ["Ss"] = Regs.Ss,
        ["Fs_base"] = Regs.Fs_base,
        ["Gs_base"] = Regs.Gs_base,
        ["Ds"] = Regs.Ds,
        ["Es"] = Regs.Es,
        ["Fs"] = Regs.Fs,
        ["Gs"] = Regs.Gs,
    };

    /// <summary>Implements PTRACE_GETREGS.</summary>
    public Errno PtraceGetRegs(IWriter dst, out int n)
    {
        PtraceRegs regs = PtraceGetRegsValue();
        return dst.Write(Marshaller.AsBytes(ref regs), out n);
    }

    /// <summary>
    /// Returns the registers as ptrace shows them. Linux before 4.7 shows the
    /// TLS selectors when a 32-bit fs_base or gs_base is in use; the sentry
    /// always keeps fs and gs zero, so it reports those selectors to match.
    /// </summary>
    internal PtraceRegs PtraceGetRegsValue()
    {
        PtraceRegs regs = Regs;
        if (regs.Fs == 0 && regs.Fs_base <= 0xffffffff)
        {
            regs.Fs = FsTlsSel;
        }
        if (regs.Gs == 0 && regs.Gs_base <= 0xffffffff)
        {
            regs.Gs = GsTlsSel;
        }
        return regs;
    }

    /// <summary>Implements PTRACE_SETREGS.</summary>
    public Errno PtraceSetRegs(IReader src, out int n)
    {
        n = 0;
        Span<byte> buf = stackalloc byte[Unsafe.SizeOf<PtraceRegs>()];
        buf.Clear();
        Errno err = Fpu.GoIo.ReadFull(src, buf, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return PtraceSetRegsFrom(buf, out n);
    }

    /// <summary>The validation and update of PtraceSetRegs, from a register image.</summary>
    internal Errno PtraceSetRegsFrom(ReadOnlySpan<byte> buf, out int n)
    {
        n = 0;
        PtraceRegs regs = MemoryMarshal.Read<PtraceRegs>(buf);
        // Truncate segment registers to 16 bits.
        regs.Cs = (ushort)regs.Cs;
        regs.Ds = (ushort)regs.Ds;
        regs.Es = (ushort)regs.Es;
        regs.Fs = (ushort)regs.Fs;
        regs.Gs = (ushort)regs.Gs;
        regs.Ss = (ushort)regs.Ss;
        // Linux validates in arch/x86/kernel/ptrace.c:putreg().
        if (!IsUserSegmentSelector(regs.Cs) ||
            (regs.Ds != 0 && !IsUserSegmentSelector(regs.Ds)) ||
            (regs.Es != 0 && !IsUserSegmentSelector(regs.Es)) ||
            (regs.Fs != 0 && !IsUserSegmentSelector(regs.Fs)) ||
            (regs.Gs != 0 && !IsUserSegmentSelector(regs.Gs)) ||
            !IsUserSegmentSelector(regs.Ss) ||
            !IsValidSegmentBase(regs.Fs_base) ||
            !IsValidSegmentBase(regs.Gs_base))
        {
            return Errno.EIO;
        }
        // CS and SS are validated, but changes are silently ignored on amd64.
        regs.Cs = Regs.Cs;
        regs.Ss = Regs.Ss;
        // fs_base and gs_base changes reset fs and gs, as do_arch_prctl does.
        if (regs.Fs_base != Regs.Fs_base)
        {
            regs.Fs = 0;
        }
        if (regs.Gs_base != Regs.Gs_base)
        {
            regs.Gs = 0;
        }
        // Ignore stale TLS selectors; see PtraceGetRegsValue.
        if (regs.Fs == FsTlsSel && regs.Fs_base != 0)
        {
            regs.Fs = 0;
        }
        if (regs.Gs == GsTlsSel && regs.Gs_base != 0)
        {
            regs.Gs = 0;
        }
        regs.Eflags = (Regs.Eflags & ~EflagsPtraceMutable) | (regs.Eflags & EflagsPtraceMutable);
        Regs = regs;
        n = PtraceRegistersSize;
        return Errno.NOERRNO;
    }

    /// <summary>Reports whether the selector has privilege level 3 (USER_RPL).</summary>
    internal static bool IsUserSegmentSelector(ulong reg) => (reg & 3) == 3;

    /// <summary>Reports whether the segment base is a canonical user address.</summary>
    internal static bool IsValidSegmentBase(ulong reg) => reg < Context64.MaxAddr64;

    /// <summary>Register set NT_PRSTATUS.</summary>
    internal const ulong NT_PRSTATUS = 1;

    /// <summary>Register set NT_PRFPREG.</summary>
    internal const ulong NT_PRFPREG = 2;

    /// <summary>Register set NT_X86_XSTATE.</summary>
    internal const ulong NT_X86_XSTATE = 0x202;

    /// <summary>Implements PTRACE_GETREGSET.</summary>
    public Errno PtraceGetRegSet(ulong regset, IWriter dst, int maxlen, FeatureSet fs, out int n)
    {
        switch (regset)
        {
            case NT_PRSTATUS:
                if (maxlen <= 0)
                {
                    n = 0;
                    return Errno.EFAULT;
                }
                // Linux kernel/ptrace.c:ptrace_regset() writes
                // min(maxlen, sizeof(user_regs_struct)) bytes.
                if (maxlen >= PtraceRegistersSize)
                {
                    return PtraceGetRegs(dst, out n);
                }
                PtraceRegs regs = PtraceGetRegsValue();
                return dst.Write(Marshaller.AsBytes(ref regs)[..maxlen], out n);
            case NT_PRFPREG:
                return fpState.PtraceGetFPRegs(dst, maxlen, out n);
            case NT_X86_XSTATE:
                return fpState.PtraceGetXstateRegs(dst, maxlen, fs, out n);
            default:
                n = 0;
                return Errno.EINVAL;
        }
    }

    /// <summary>Implements PTRACE_SETREGSET.</summary>
    public Errno PtraceSetRegSet(ulong regset, IReader src, int maxlen, FeatureSet fs, out int n)
    {
        switch (regset)
        {
            case NT_PRSTATUS:
                if (maxlen < PtraceRegistersSize)
                {
                    n = 0;
                    return Errno.EFAULT;
                }
                return PtraceSetRegs(src, out n);
            case NT_PRFPREG:
                return fpState.PtraceSetFPRegs(src, maxlen, out n);
            case NT_X86_XSTATE:
                return fpState.PtraceSetXstateRegs(src, maxlen, fs, out n);
            default:
                n = 0;
                return Errno.EINVAL;
        }
    }

    /// <summary>
    /// Reports whether every register must be restored, because SYSRET
    /// cannot produce the final state: RCX must equal RIP, R11 must equal
    /// EFLAGS without RF or VM, and CS and SS must hold the user selectors.
    /// </summary>
    public bool FullRestore()
    {
        bool fastRestore = Regs.Rcx == Regs.Rip &&
            Regs.Eflags == Regs.R11 &&
            (Regs.Eflags & Context64.EflagsRF) == 0 &&
            (Regs.Eflags & Context64.EflagsVM) == 0 &&
            Regs.Cs == Context64.UserCS &&
            Regs.Ss == Context64.UserDS;
        return !fastRestore;
    }

    /// <summary>Converts loaded FP state for this processor (Go <c>afterLoad</c>).</summary>
    public void AfterLoad() => FpuState.AfterLoad(ref fpState);
}

/// <summary>An AMD64 thread context (Go <c>arch.Context64</c> on amd64).</summary>
public sealed partial class Context64 : State, IArchContext
{
    /// <summary>The width of the syscall, sysenter, and int 0x80 instructions.</summary>
    public const ulong SyscallWidth = 2;

    /// <summary>The syscall number of restart_syscall(2).</summary>
    public const ulong RestartSyscallNr = 219;

    /// <summary>The x86 trap flag.</summary>
    public const ulong X86TrapFlag = 1UL << 8;

    /// <summary>The x86 trap instruction.</summary>
    public static ReadOnlySpan<byte> TrapInstruction => [0xcc];

    /// <summary>The x86 CPUID instruction.</summary>
    public static ReadOnlySpan<byte> CPUIDInstruction => [0x0f, 0xa2];

    internal const ulong EflagsCF = 1UL << 0;
    internal const ulong EflagsPF = 1UL << 2;
    internal const ulong EflagsAF = 1UL << 4;
    internal const ulong EflagsZF = 1UL << 6;
    internal const ulong EflagsSF = 1UL << 7;
    internal const ulong EflagsTF = 1UL << 8;
    internal const ulong EflagsIF = 1UL << 9;
    internal const ulong EflagsDF = 1UL << 10;
    internal const ulong EflagsOF = 1UL << 11;
    internal const ulong EflagsIOPL = 3UL << 12;
    internal const ulong EflagsNT = 1UL << 14;
    internal const ulong EflagsRF = 1UL << 16;
    internal const ulong EflagsVM = 1UL << 17;
    internal const ulong EflagsAC = 1UL << 18;
    internal const ulong EflagsVIF = 1UL << 19;
    internal const ulong EflagsVIP = 1UL << 20;
    internal const ulong EflagsID = 1UL << 21;

    /// <summary>The guest ring 3 code selector.</summary>
    internal const ulong UserCS = 0x33;

    /// <summary>The guest ring 3 32-bit code selector.</summary>
    internal const ulong User32CS = 0x23;

    /// <summary>The guest ring 3 data selector.</summary>
    internal const ulong UserDS = 0x2b;

    private const ulong PageSize = 4096;

    /// <summary>The highest user address, exclusive (Linux TASK_SIZE).</summary>
    internal const ulong MaxAddr64 = (1UL << 47) - PageSize;

    /// <summary>The maximum stack randomization (Linux stack_maxrandom_size).</summary>
    internal const ulong MaxStackRand64 = 16UL << 30;

    /// <summary>The maximum mmap randomization (Linux arch_mmap_rnd).</summary>
    internal const ulong MaxMmapRand64 = (1UL << 28) * PageSize;

    /// <summary>The minimum stack gap at the top of the address space (Linux MIN_GAP).</summary>
    internal const ulong MinGap64 = (128UL << 20) + MaxStackRand64;

    /// <summary>The standard PIE load address (Linux ELF_ET_DYN_BASE).</summary>
    internal const ulong PreferredPIELoadAddr = MaxAddr64 / 3 * 2;

    /// <summary>The bottom of the top-down range that TSAN expects.</summary>
    internal const ulong PreferredTopDownAllocMin = 0x7e8000000000;

    internal const ulong PreferredAllocationGap = 128UL << 30;

    internal const ulong PreferredTopDownBaseMin = PreferredTopDownAllocMin + PreferredAllocationGap;

    /// <summary>The smallest randomization kept to stay above PreferredTopDownBaseMin.</summary>
    internal const ulong MinMmapRand64 = (1UL << 26) * PageSize;

    /// <summary>The size of Linux struct user on amd64.</summary>
    internal const ulong UserStructSize = 928;

    /// <summary>The access of an unresolved fault, consumed by the next signal frame.</summary>
    /// <remarks>Go keeps it in a weak map to leave the saved layout alone; a field is equivalent.</remarks>
    private AccessType _pendingFaultAccess;

    /// <summary>
    /// Returns a new context with the initial Linux registers
    /// (process_64.c:start_thread) and fresh FP state. Throws for other
    /// architectures.
    /// </summary>
    public static Context64 New(ArchKind arch)
    {
        if (arch != ArchKind.AMD64)
        {
            throw new InvalidOperationException($"unknown architecture {arch}");
        }
        var c = new Context64();
        c.fpState = FpuPkg.NewState();
        c.Regs.Eflags = EflagsIF;
        c.Regs.Cs = UserCS;
        c.Regs.Ss = UserDS;
        return c;
    }

    /// <inheritdoc/>
    public ArchKind Arch() => ArchKind.AMD64;

    /// <summary>Returns a reference to the FP state.</summary>
    public ref FpuState FloatingPointData() => ref fpState;

    /// <summary>Returns an exact copy of this context.</summary>
    public new Context64 Fork()
    {
        var c = new Context64 { Regs = Regs };
        c.fpState = fpState.Fork();
        return c;
    }

    /// <inheritdoc/>
    public ulong Return() => Regs.Rax;

    /// <inheritdoc/>
    public void SetReturn(ulong value) => Regs.Rax = value;

    /// <inheritdoc/>
    public ulong IP() => Regs.Rip;

    /// <inheritdoc/>
    public void SetIP(ulong value) => Regs.Rip = value;

    /// <inheritdoc/>
    public ulong Stack() => Regs.Rsp;

    /// <inheritdoc/>
    public void SetStack(ulong value) => Regs.Rsp = value;

    /// <inheritdoc/>
    public ulong FramePointer() => Regs.Rbp;

    /// <inheritdoc/>
    public ulong TLS() => Regs.Fs_base;

    /// <inheritdoc/>
    public bool SetTLS(ulong value)
    {
        if (!IsValidSegmentBase(value))
        {
            return false;
        }
        Regs.Fs = 0;
        Regs.Fs_base = value;
        return true;
    }

    /// <inheritdoc/>
    public ulong GS() => Regs.Gs_base;

    /// <inheritdoc/>
    public bool SetGS(ulong value)
    {
        if (!IsValidSegmentBase(value))
        {
            return false;
        }
        Regs.Gs = 0;
        Regs.Gs_base = value;
        return true;
    }

    /// <inheritdoc/>
    public void SetOldRSeqInterruptedIP(ulong value) => Regs.R10 = value;

    /// <summary>Returns the native value of val; native words are 64 bits.</summary>
    public ulong Native(ulong val) => val;

    /// <inheritdoc/>
    public ulong Width() => 8;

    /// <inheritdoc/>
    public void SyscallSaveOrig()
    {
    }

    /// <inheritdoc/>
    public ulong SyscallNo() => Regs.Orig_rax;

    /// <inheritdoc/>
    public SyscallArguments SyscallArgs()
    {
        SyscallArguments a = default;
        a[0] = new SyscallArgument(Regs.Rdi);
        a[1] = new SyscallArgument(Regs.Rsi);
        a[2] = new SyscallArgument(Regs.Rdx);
        a[3] = new SyscallArgument(Regs.R10);
        a[4] = new SyscallArgument(Regs.R8);
        a[5] = new SyscallArgument(Regs.R9);
        return a;
    }

    /// <inheritdoc/>
    public void RestartSyscall()
    {
        Regs.Rip -= SyscallWidth;
        Regs.Rax = Regs.Orig_rax;
    }

    /// <inheritdoc/>
    public void RestartSyscallWithRestartBlock()
    {
        Regs.Rip -= SyscallWidth;
        Regs.Rax = RestartSyscallNr;
    }

    /// <summary>Returns a random page-aligned value below max.</summary>
    private static Addr MmapRand(ulong max) => new Addr((ulong)Rand.Int63n((long)max)).RoundDown();

    /// <inheritdoc/>
    public Errno NewMmapLayout(Addr min, Addr max, LimitSet r, out MmapLayout layout)
    {
        layout = default;
        min = min.RoundUp(out bool ok);
        if (!ok)
        {
            return Errno.EINVAL;
        }
        if (max > MaxAddr64)
        {
            max = MaxAddr64;
        }
        max = max.RoundDown();

        if (min > max)
        {
            return Errno.EINVAL;
        }

        Limit stackSize = r.Get(LimitType.Stack);

        // MAX_GAP in Linux.
        ulong maxGap = max.Value / 6 * 5;
        ulong gap = stackSize.Cur;
        if (gap < MinGap64)
        {
            gap = MinGap64;
        }
        if (gap > maxGap)
        {
            gap = maxGap;
        }
        MmapDirection defaultDir = MmapDirection.MmapTopDown;
        if (stackSize.Cur == LimitsPkg.Infinity)
        {
            defaultDir = MmapDirection.MmapBottomUp;
        }

        ulong topDownMin = max.Value - gap - MaxMmapRand64;
        ulong maxRand = MaxMmapRand64;
        if (topDownMin < PreferredTopDownBaseMin)
        {
            // Try to keep TopDownBase above PreferredTopDownBaseMin by
            // shrinking maxRand.
            ulong maxAdjust = maxRand - MinMmapRand64;
            ulong needAdjust = PreferredTopDownBaseMin - topDownMin;
            if (needAdjust <= maxAdjust)
            {
                maxRand -= needAdjust;
            }
        }

        Addr rnd = MmapRand(maxRand);
        var l = new MmapLayout(
            MinAddr: min,
            MaxAddr: max,
            // TASK_UNMAPPED_BASE in Linux.
            BottomUpBase: new Addr(max.Value / 3 + rnd.Value).RoundDown(),
            TopDownBase: new Addr(max.Value - gap - rnd.Value).RoundDown(),
            DefaultDirection: defaultDir,
            // Stack allocations use the possibly reduced randomization to
            // stay out of the gap.
            MaxStackRand: maxRand);

        if (!l.Valid())
        {
            throw new InvalidOperationException($"Invalid MmapLayout: {l}");
        }

        layout = l;
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Addr PIELoadAddress(in MmapLayout l)
    {
        Addr @base = PreferredPIELoadAddr;
        Addr max = @base.AddLength(MaxMmapRand64, out bool ok);
        if (!ok)
        {
            throw new InvalidOperationException($"preferredPIELoadAddr {@base} too large");
        }

        if (max > l.MaxAddr)
        {
            // The preferred address does not fit; use 2/3 of TopDownBase as
            // Linux does. TSAN won't like this.
            @base = l.TopDownBase.Value / 3 * 2;
        }

        return @base + MmapRand(MaxMmapRand64).Value;
    }

    /// <inheritdoc/>
    public Errno PtracePeekUser(ulong addr, out ulong value)
    {
        value = 0;
        if ((addr & 7) != 0 || addr >= UserStructSize)
        {
            return Errno.EIO;
        }
        // PEEKUSER and POKEUSER only reach regs and u_debugreg; other fields
        // read as 0 and ignore writes.
        if (addr < (ulong)PtraceRegistersSize)
        {
            PtraceRegs regs = PtraceGetRegsValue();
            value = BinaryPrimitives.ReadUInt64LittleEndian(Marshaller.AsBytes(ref regs)[(int)addr..]);
        }
        // x86 debug registers are missing.
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno PtracePokeUser(ulong addr, ulong data)
    {
        if ((addr & 7) != 0 || addr >= UserStructSize)
        {
            return Errno.EIO;
        }
        if (addr < (ulong)PtraceRegistersSize)
        {
            PtraceRegs regs = PtraceGetRegsValue();
            Span<byte> buf = Marshaller.AsBytes(ref regs);
            BinaryPrimitives.WriteUInt64LittleEndian(buf[(int)addr..], data);
            return PtraceSetRegsFrom(buf, out _);
        }
        // x86 debug registers are missing.
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public void SetFaultAccess(AccessType at) => _pendingFaultAccess = at.Any() ? at : default;
}
