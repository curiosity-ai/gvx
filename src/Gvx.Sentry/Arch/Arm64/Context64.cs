// Port of pkg/sentry/arch/arch_aarch64.go, arch_arm64.go, and
// syscalls_arm64.go.

using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Io;
using Gvx.Marshalling;
using Gvx.Sentry.Limits;
using ArchKind = Gvx.Sentry.Arch.Arch;
using FeatureSet = Gvx.Cpuid.Arm64.FeatureSet;
using FpuPkg = Gvx.Sentry.Arch.Fpu.Arm64.Fpu;
using FpuState = Gvx.Sentry.Arch.Fpu.Arm64.State;
using LimitsPkg = Gvx.Sentry.Limits.Limits;
using PtraceRegs = Gvx.Abi.Arm64.PtraceRegs;

namespace Gvx.Sentry.Arch.Arm64;

/// <summary>
/// The arm64 registers: linux.PtraceRegs followed by TPIDR_EL0 (Go
/// <c>arch.Registers</c> on arm64). The first 272 bytes are the PtraceRegs image.
/// </summary>
[StructLayout(LayoutKind.Explicit, Size = 280)]
public struct Registers
{
    [FieldOffset(0)] public Array31<ulong> Regs;
    [FieldOffset(248)] public ulong Sp;
    [FieldOffset(256)] public ulong Pc;
    [FieldOffset(264)] public ulong Pstate;

    /// <summary>The EL0 read/write software thread ID register.</summary>
    [FieldOffset(272)] public ulong TPIDR_EL0;

    /// <summary>The size of the PtraceRegs part.</summary>
    internal const int PtraceRegsSize = 272;

    /// <summary>The embedded PtraceRegs.</summary>
    public PtraceRegs PtraceRegs
    {
        readonly get => MemoryMarshal.Read<PtraceRegs>(MemoryMarshal.AsBytes(new ReadOnlySpan<Registers>(in this)));
        set => MemoryMarshal.Write(MemoryMarshal.AsBytes(new Span<Registers>(ref this)), in value);
    }

    /// <summary>SPSR_ELx bits that are always RES0 (ARM DDI 0487D.a).</summary>
    internal const ulong SPSR_EL1_AARCH64_RES0_BITS = 0xffffffff0cdfe020;

    internal readonly bool UserMode() => (Pstate & Linux.Arm64.PSR_MODE_MASK) == Linux.Arm64.PSR_MODE_EL0t;

    /// <summary>
    /// Clears the RES0 bits of Pstate and reports whether it is a valid 64-bit
    /// EL0t state with D, A, I, and F clear. Otherwise forces it to EL0t,
    /// keeping only N, Z, C, and V.
    /// </summary>
    internal bool ValidRegs()
    {
        Pstate &= ~SPSR_EL1_AARCH64_RES0_BITS;

        if (UserMode() && (Pstate & Linux.Arm64.PSR_MODE32_BIT) == 0 &&
            (Pstate & Linux.Arm64.PSR_D_BIT) == 0 &&
            (Pstate & Linux.Arm64.PSR_A_BIT) == 0 &&
            (Pstate & Linux.Arm64.PSR_I_BIT) == 0 &&
            (Pstate & Linux.Arm64.PSR_F_BIT) == 0)
        {
            return true;
        }

        // Force PSR to a valid 64-bit EL0t.
        Pstate &= (ulong)Linux.Arm64.PSR_N_BIT | Linux.Arm64.PSR_Z_BIT | Linux.Arm64.PSR_C_BIT | Linux.Arm64.PSR_V_BIT;
        return false;
    }
}

/// <summary>The architecture state of an aarch64 thread (Go <c>arch.State</c> on arm64).</summary>
public partial class State
{
    /// <summary>The system registers.</summary>
    public Registers Regs;

    /// <summary>The floating point state.</summary>
    internal FpuState fpState;

    /// <summary>The value of R0 at syscall entry.</summary>
    public ulong OrigR0;

    /// <summary>The size of struct user_pt_regs.</summary>
    internal const int PtraceRegistersSize = Registers.PtraceRegsSize;

    /// <summary>Register set NT_PRSTATUS.</summary>
    internal const ulong NT_PRSTATUS = 1;

    /// <summary>Register set NT_PRFPREG.</summary>
    internal const ulong NT_PRFPREG = 2;

    /// <summary>Register set NT_ARM_TLS.</summary>
    internal const ulong NT_ARM_TLS = 0x401;

    /// <summary>Returns an identical copy of the state.</summary>
    public State Fork() => new() { Regs = Regs, fpState = fpState.Fork(), OrigR0 = OrigR0 };

    /// <summary>A protobuf of the system registers (Go <c>State.Proto</c>, arch_aarch64.go).</summary>
    public Gvx.Sentry.Arch.Proto.Registers ToProto() => new()
    {
        Arm64 = new Gvx.Sentry.Arch.Proto.ARM64Registers
        {
            R0 = Regs.Regs[0],
            R1 = Regs.Regs[1],
            R2 = Regs.Regs[2],
            R3 = Regs.Regs[3],
            R4 = Regs.Regs[4],
            R5 = Regs.Regs[5],
            R6 = Regs.Regs[6],
            R7 = Regs.Regs[7],
            R8 = Regs.Regs[8],
            R9 = Regs.Regs[9],
            R10 = Regs.Regs[10],
            R11 = Regs.Regs[11],
            R12 = Regs.Regs[12],
            R13 = Regs.Regs[13],
            R14 = Regs.Regs[14],
            R15 = Regs.Regs[15],
            R16 = Regs.Regs[16],
            R17 = Regs.Regs[17],
            R18 = Regs.Regs[18],
            R19 = Regs.Regs[19],
            R20 = Regs.Regs[20],
            R21 = Regs.Regs[21],
            R22 = Regs.Regs[22],
            R23 = Regs.Regs[23],
            R24 = Regs.Regs[24],
            R25 = Regs.Regs[25],
            R26 = Regs.Regs[26],
            R27 = Regs.Regs[27],
            R28 = Regs.Regs[28],
            R29 = Regs.Regs[29],
            R30 = Regs.Regs[30],
            Sp = Regs.Sp,
            Pc = Regs.Pc,
            Pstate = Regs.Pstate,
            Tls = Regs.TPIDR_EL0,
        },
    };

    /// <summary>Returns this state (Go <c>StateData</c>).</summary>
    public State StateData() => this;

    /// <summary>Always false: ptrace single-step is not supported on arm64.</summary>
    public bool SingleStep() => false;

    /// <summary>Does nothing: ptrace single-step is not supported on arm64.</summary>
    public void SetSingleStep()
    {
    }

    /// <summary>Does nothing: ptrace single-step is not supported on arm64.</summary>
    public void ClearSingleStep()
    {
    }

    /// <summary>Returns every register by name.</summary>
    public Dictionary<string, ulong> RegisterMap()
    {
        var m = new Dictionary<string, ulong>(35);
        for (int i = 0; i < 31; i++)
        {
            m["R" + i] = Regs.Regs[i];
        }
        m["Sp"] = Regs.Sp;
        m["Pc"] = Regs.Pc;
        m["Pstate"] = Regs.Pstate;
        m["Tls"] = Regs.TPIDR_EL0;
        return m;
    }

    /// <summary>Implements PTRACE_GETREGS.</summary>
    public Errno PtraceGetRegs(IWriter dst, out int n) =>
        dst.Write(Marshaller.AsBytes(ref Regs)[..PtraceRegistersSize], out n);

    /// <summary>Implements PTRACE_SETREGS. TPIDR_EL0 is not part of the set and stays.</summary>
    public Errno PtraceSetRegs(IReader src, out int n)
    {
        n = 0;
        Span<byte> buf = stackalloc byte[PtraceRegistersSize];
        buf.Clear();
        Errno err = Fpu.GoIo.ReadFull(src, buf, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Registers regs = default;
        buf.CopyTo(Marshaller.AsBytes(ref regs));
        if (!regs.ValidRegs())
        {
            return Errno.EINVAL;
        }
        regs.TPIDR_EL0 = Regs.TPIDR_EL0;
        Regs = regs;
        n = PtraceRegistersSize;
        return Errno.NOERRNO;
    }

    /// <summary>Does nothing: floating point ptrace is not supported on arm64.</summary>
    public Errno PtraceGetFPRegs(IWriter dst, out int n)
    {
        n = 0;
        return Errno.NOERRNO;
    }

    /// <summary>Does nothing: floating point ptrace is not supported on arm64.</summary>
    public Errno PtraceSetFPRegs(IReader src, out int n)
    {
        n = 0;
        return Errno.NOERRNO;
    }

    /// <summary>Implements PTRACE_GETREGSET.</summary>
    public Errno PtraceGetRegSet(ulong regset, IWriter dst, int maxlen, FeatureSet fs, out int n)
    {
        if (regset != NT_PRSTATUS)
        {
            n = 0;
            return Errno.EINVAL;
        }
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
        return dst.Write(Marshaller.AsBytes(ref Regs)[..maxlen], out n);
    }

    /// <summary>Implements PTRACE_SETREGSET.</summary>
    public Errno PtraceSetRegSet(ulong regset, IReader src, int maxlen, FeatureSet fs, out int n)
    {
        if (regset != NT_PRSTATUS)
        {
            n = 0;
            return Errno.EINVAL;
        }
        if (maxlen < PtraceRegistersSize)
        {
            n = 0;
            return Errno.EFAULT;
        }
        return PtraceSetRegs(src, out n);
    }

    /// <summary>Always false: arm64 never needs a full restore.</summary>
    public bool FullRestore() => false;
}

/// <summary>An ARM64 thread context (Go <c>arch.Context64</c> on arm64).</summary>
public sealed partial class Context64 : State, IArchContext
{
    /// <summary>The width of instructions.</summary>
    public const ulong SyscallWidth = 4;

    /// <summary>The syscall number of restart_syscall(2).</summary>
    public const ulong RestartSyscallNr = 128;

    /// <summary>The mask of the trap flag.</summary>
    public const ulong ARMTrapFlag = 1UL << 21;

    /// <summary>CPUID does not exist on arm64.</summary>
    public static ReadOnlySpan<byte> CPUIDInstruction => [];

    /// <summary>The FP states to restore on sigreturn, innermost last.</summary>
    internal readonly List<FpuState> sigFPState = [];

    /// <summary>The access of an unresolved fault, consumed by the next signal frame.</summary>
    /// <remarks>Go keeps it in a weak map to leave the saved layout alone; a field is equivalent.</remarks>
    private AccessType _pendingFaultAccess;

    /// <summary>Returns a new context with fresh FP state. Throws for other architectures.</summary>
    public static Context64 New(ArchKind arch)
    {
        if (arch != ArchKind.ARM64)
        {
            throw new InvalidOperationException($"unknown architecture {arch}");
        }
        var c = new Context64();
        c.fpState = FpuPkg.NewState();
        return c;
    }

    /// <inheritdoc/>
    public ArchKind Arch() => ArchKind.ARM64;

    /// <summary>Returns a reference to the FP state.</summary>
    public ref FpuState FloatingPointData() => ref fpState;

    /// <summary>Returns an exact copy of this context.</summary>
    public new Context64 Fork()
    {
        var c = new Context64 { Regs = Regs, OrigR0 = OrigR0 };
        c.fpState = fpState.Fork();
        foreach (FpuState s in sigFPState)
        {
            c.sigFPState.Add(s.Fork());
        }
        return c;
    }

    // General purpose registers on arm64: R0 to R7 hold parameters and
    // results, R8 the indirect result location, R9 to R15 are temporaries,
    // R16 and R17 are intra-procedure-call scratch, R18 is the platform
    // register, R19 to R28 are callee-saved, R29 is the frame pointer, and
    // R30 is the link register.

    /// <inheritdoc/>
    public ulong Return() => Regs.Regs[0];

    /// <inheritdoc/>
    public void SetReturn(ulong value) => Regs.Regs[0] = value;

    /// <inheritdoc/>
    public ulong IP() => Regs.Pc;

    /// <inheritdoc/>
    public void SetIP(ulong value) => Regs.Pc = value;

    /// <inheritdoc/>
    public ulong Stack() => Regs.Sp;

    /// <inheritdoc/>
    public void SetStack(ulong value) => Regs.Sp = value;

    /// <inheritdoc/>
    public ulong FramePointer() => Regs.Regs[29];

    /// <inheritdoc/>
    public ulong TLS() => Regs.TPIDR_EL0;

    /// <summary>Sets the TLS pointer. arm64 does not validate it.</summary>
    public bool SetTLS(ulong value)
    {
        Regs.TPIDR_EL0 = value;
        return true;
    }

    /// <inheritdoc/>
    public ulong GS() => 0;

    /// <inheritdoc/>
    public bool SetGS(ulong value) => false;

    /// <inheritdoc/>
    public void SetOldRSeqInterruptedIP(ulong value) => Regs.Regs[3] = value;

    /// <summary>Returns the native value of val; native words are 64 bits.</summary>
    public ulong Native(ulong val) => val;

    /// <inheritdoc/>
    public ulong Width() => 8;

    /// <summary>
    /// Saves R0, which the syscall handler clobbers. Linux saves it in
    /// pt_regs.orig_x0, which user space cannot read.
    /// </summary>
    public void SyscallSaveOrig() => OrigR0 = Regs.Regs[0];

    /// <inheritdoc/>
    public ulong SyscallNo() => Regs.Regs[8];

    /// <inheritdoc/>
    public SyscallArguments SyscallArgs()
    {
        SyscallArguments a = default;
        a[0] = new SyscallArgument(OrigR0);
        a[1] = new SyscallArgument(Regs.Regs[1]);
        a[2] = new SyscallArgument(Regs.Regs[2]);
        a[3] = new SyscallArgument(Regs.Regs[3]);
        a[4] = new SyscallArgument(Regs.Regs[4]);
        a[5] = new SyscallArgument(Regs.Regs[5]);
        return a;
    }

    /// <summary>Rewinds over the syscall instruction and restores R0 (Linux do_signal).</summary>
    public void RestartSyscall()
    {
        Regs.Pc -= SyscallWidth;
        Regs.Regs[0] = OrigR0;
    }

    /// <inheritdoc/>
    public void RestartSyscallWithRestartBlock()
    {
        Regs.Pc -= SyscallWidth;
        Regs.Regs[0] = OrigR0;
        Regs.Regs[8] = RestartSyscallNr;
    }

    /// <summary>Returns a random page-aligned value below max.</summary>
    private static Addr MmapRand(ulong max) => new Addr((ulong)Rand.Int63n((long)max)).RoundDown();

    /// <inheritdoc/>
    public Errno NewMmapLayout(Addr min, Addr max, LimitSet r, out MmapLayout layout)
    {
        layout = default;
        AddressSpace a = AddressSpace.Current;
        min = min.RoundUp(out bool ok);
        if (!ok)
        {
            return Errno.EINVAL;
        }
        if (max > a.MaxAddr64)
        {
            max = a.MaxAddr64;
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
        if (gap < AddressSpace.MinGap64)
        {
            gap = AddressSpace.MinGap64;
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

        ulong topDownMin = max.Value - gap - a.MaxMmapRand64;
        ulong maxRand = a.MaxMmapRand64;
        if (topDownMin < a.PreferredTopDownBaseMin)
        {
            // Try to keep TopDownBase above PreferredTopDownBaseMin by
            // shrinking maxRand.
            ulong maxAdjust = maxRand - a.MinMmapRand64;
            ulong needAdjust = a.PreferredTopDownBaseMin - topDownMin;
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
            // Stack randomization uses STACK_RND_MASK, which is independent
            // of the mmap randomization and the same for every VA width.
            MaxStackRand: AddressSpace.MaxStackRand64);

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
        AddressSpace a = AddressSpace.Current;
        Addr @base = a.PreferredPIELoadAddr;
        Addr max = @base.AddLength(a.MaxMmapRand64, out bool ok);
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

        return @base + MmapRand(a.MaxMmapRand64).Value;
    }

    /// <summary>Returns 0: full ptrace is not supported on arm64.</summary>
    public Errno PtracePeekUser(ulong addr, out ulong value)
    {
        value = 0;
        return Errno.NOERRNO;
    }

    /// <summary>Does nothing: full ptrace is not supported on arm64.</summary>
    public Errno PtracePokeUser(ulong addr, ulong data) => Errno.NOERRNO;

    /// <inheritdoc/>
    public void SetFaultAccess(AccessType at) => _pendingFaultAccess = at.Any() ? at : default;

    /// <summary>
    /// Sets the address space layout from the host task size. Every platform
    /// must call it once at initialization, before creating any context:
    /// systrap passes linux.TaskSize, KVM passes 1 &lt;&lt; 48.
    /// </summary>
    public static void ConfigureAddressSpace(ulong taskSize) => AddressSpace.Current = AddressSpace.For(taskSize);
}

/// <summary>
/// The arm64 address space layout parameters, which depend on the virtual
/// address width (Go's package variables set by ConfigureAddressSpace).
/// </summary>
internal sealed record AddressSpace(
    ulong MaxAddr64,
    ulong MaxMmapRand64,
    ulong MinMmapRand64,
    ulong PreferredTopDownAllocMin,
    ulong PreferredAllocationGap,
    ulong PreferredPIELoadAddr)
{
    // 39-bit VA: 3-level page tables, 512 GB.
    internal const ulong MaxAddr64VA39 = 1UL << 39;
    internal const ulong PreferredTopDownAllocMinVA39 = 0x5800000000;
    internal const ulong PreferredAllocationGapVA39 = 16UL << 30;
    internal const ulong PreferredPIELoadAddrVA39 = MaxAddr64VA39 / 3 * 2;

    // 48-bit VA: 4-level page tables, 256 TB.
    internal const ulong MaxAddr64VA48 = 1UL << 48;
    internal const ulong MinMmapRand64VA48 = 1UL << 30;
    internal const ulong PreferredTopDownAllocMinVA48 = 0xfc8000000000;
    internal const ulong PreferredAllocationGapVA48 = 128UL << 30;
    internal const ulong PreferredPIELoadAddrVA48 = MaxAddr64VA48 / 3 * 2;

    // 52-bit VA: 5-level page tables, 4 PB. PIE stays in the 48-bit window
    // (DEFAULT_MAP_WINDOW_64), and mmap randomization stays at the 48-bit
    // maximum, as in Linux.
    internal const ulong MaxAddr64VA52 = 1UL << 52;
    internal const ulong MinMmapRand64VA52 = 1UL << 30;
    internal const ulong PreferredTopDownAllocMinVA52 = 0x7e80000000000;
    internal const ulong PreferredAllocationGapVA52 = 128UL << 30;
    internal const ulong PreferredPIELoadAddrVA52 = MaxAddr64VA48 / 3 * 2;

    // Randomization ranges are counted in pages, as in Linux.
    internal static readonly ulong MaxMmapRand64VA39 = (1UL << 24) * HostArch.PageSize;
    internal static readonly ulong MinMmapRand64VA39 = (1UL << 18) * HostArch.PageSize;
    internal static readonly ulong MaxMmapRand64VA48 = (1UL << 28) * HostArch.PageSize;
    internal static readonly ulong MaxMmapRand64VA52 = (1UL << 28) * HostArch.PageSize;

    /// <summary>The maximum stack randomization (STACK_RND_MASK &lt;&lt; PAGE_SHIFT), for every VA width.</summary>
    internal static readonly ulong MaxStackRand64 = 0x3ffffUL << HostArch.PageShift;

    /// <summary>The minimum stack gap at the top of the address space (Linux MIN_GAP).</summary>
    internal static readonly ulong MinGap64 = (128UL << 20) + MaxStackRand64;

    /// <summary>The lowest TopDownBase that keeps the preferred allocation gap.</summary>
    internal ulong PreferredTopDownBaseMin => PreferredTopDownAllocMin + PreferredAllocationGap;

    private static readonly AddressSpace s_va48 = new(MaxAddr64VA48, MaxMmapRand64VA48, MinMmapRand64VA48,
        PreferredTopDownAllocMinVA48, PreferredAllocationGapVA48, PreferredPIELoadAddrVA48);

    private static AddressSpace s_current = s_va48;

    /// <summary>The active layout; 48-bit until ConfigureAddressSpace runs.</summary>
    internal static AddressSpace Current
    {
        get => Volatile.Read(ref s_current);
        set => Volatile.Write(ref s_current, value);
    }

    /// <summary>Returns the layout for taskSize, or throws for an unsupported size.</summary>
    internal static AddressSpace For(ulong taskSize) => LayoutTaskSize(taskSize) switch
    {
        1UL << 39 => new(MaxAddr64VA39, MaxMmapRand64VA39, MinMmapRand64VA39,
            PreferredTopDownAllocMinVA39, PreferredAllocationGapVA39, PreferredPIELoadAddrVA39),
        1UL << 48 => s_va48,
        1UL << 52 => new(MaxAddr64VA52, MaxMmapRand64VA52, MinMmapRand64VA52,
            PreferredTopDownAllocMinVA52, PreferredAllocationGapVA52, PreferredPIELoadAddrVA52),
        _ => throw new InvalidOperationException($"unsupported ARM64 task size: 0x{taskSize:x}"),
    };

    /// <summary>
    /// The largest layout size not above taskSize. A nested sentry sees a
    /// task size below the hardware size, because its host sentry keeps the
    /// top of the address space for stub processes.
    /// </summary>
    internal static ulong LayoutTaskSize(ulong taskSize)
    {
        foreach (ulong size in (ReadOnlySpan<ulong>)[1UL << 52, 1UL << 48, 1UL << 39])
        {
            if (taskSize >= size)
            {
                return size;
            }
        }
        return taskSize;
    }
}
