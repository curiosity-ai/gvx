// Port of the amd64 parts of pkg/ring0 that run on the host: x86.go,
// defs_amd64.go, lib_amd64.go (Init and DisableLA57), kernel.go,
// kernel_amd64.go, and kernel_unsafe.go.
//
// The guest-side code (entry_amd64.s, lib_amd64.s: sysenter, exception
// handlers, SwitchToUser, Halt, MSR and XSAVE helpers) is machine code that
// .NET cannot express. Handler addresses therefore come from the caller, and
// the per-CPU kernel entries live in pinned, page-aligned memory with Go's
// layout so that such code could use them.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Abi.Amd64;
using Gvx.Cpuid.Amd64;
using FpuState = Gvx.Sentry.Arch.Fpu.Amd64.State;
using PageTablesT = Gvx.Ring0.Pagetables.Amd64.PageTables;
using X86 = Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Ring0.Amd64;

/// <summary>An x86 exception or interrupt vector (Vector).</summary>
public enum Vector : ulong
{
    DivideByZero = 0,
    Debug = 1,
    NMI = 2,
    Breakpoint = 3,
    Overflow = 4,
    BoundRangeExceeded = 5,
    InvalidOpcode = 6,
    DeviceNotAvailable = 7,
    DoubleFault = 8,
    CoprocessorSegmentOverrun = 9,
    InvalidTSS = 10,
    SegmentNotPresent = 11,
    StackSegmentFault = 12,
    GeneralProtectionFault = 13,
    PageFault = 14,
    X87FloatingPointException = 16,
    AlignmentCheck = 17,
    MachineCheck = 18,
    SIMDFloatingPointException = 19,
    VirtualizationException = 20,
    SecurityException = 0x1e,
    SyscallInt80 = 0x80,

    /// <summary>A system call; beyond the interrupt range (Syscall).</summary>
    Syscall = 0x100,
}

/// <summary>Segment descriptor flags (SegmentDescriptorFlags).</summary>
[Flags]
public enum SegmentDescriptorFlags : uint
{
    SegmentDescriptorAccess = 1 << 8,
    SegmentDescriptorWrite = 1 << 9,
    SegmentDescriptorExpandDown = 1 << 10,
    SegmentDescriptorExecute = 1 << 11,
    SegmentDescriptorSystem = 1 << 12,
    SegmentDescriptorPresent = 1 << 15,
    SegmentDescriptorAVL = 1 << 20,
    SegmentDescriptorLong = 1 << 21,
    SegmentDescriptorDB = 1 << 22,
    SegmentDescriptorG = 1 << 23,
}

/// <summary>A segment descriptor (SegmentDescriptor): two 32-bit words.</summary>
[StructLayout(LayoutKind.Sequential, Size = 8)]
public struct SegmentDescriptor : IEquatable<SegmentDescriptor>
{
    internal uint Bits0;
    internal uint Bits1;

    public readonly uint Word0 => Bits0;

    public readonly uint Word1 => Bits1;

    /// <summary>The segment base.</summary>
    public readonly uint Base() => (Bits1 & 0xFF000000) | ((Bits1 & 0x000000FF) << 16) | (Bits0 >> 16);

    /// <summary>The segment limit, scaled by the granularity bit.</summary>
    public readonly uint Limit()
    {
        uint l = (Bits0 & 0xFFFF) | (Bits1 & 0xF0000);
        if ((Bits1 & (uint)SegmentDescriptorFlags.SegmentDescriptorG) != 0)
        {
            l <<= 12;
            l |= 0xFFF;
        }
        return l;
    }

    public readonly SegmentDescriptorFlags Flags() => (SegmentDescriptorFlags)(Bits1 & 0x00F09F00);

    /// <summary>The descriptor privilege level.</summary>
    public readonly long DPL() => (Bits1 >> 13) & 3;

    internal void SetNull()
    {
        Bits0 = 0;
        Bits1 = 0;
    }

    internal void Set(uint @base, uint limit, long dpl, SegmentDescriptorFlags flags)
    {
        flags |= SegmentDescriptorFlags.SegmentDescriptorPresent;
        if (limit >> 12 != 0)
        {
            limit >>= 12;
            flags |= SegmentDescriptorFlags.SegmentDescriptorG;
        }
        Bits0 = (@base << 16) | (limit & 0xFFFF);
        Bits1 = (@base & 0xFF000000) | ((@base >> 16) & 0xFF) | (limit & 0x000F0000) | (uint)flags | ((uint)dpl << 13);
    }

    internal void SetCode32(uint @base, uint limit, long dpl) => Set(@base, limit, dpl,
        SegmentDescriptorFlags.SegmentDescriptorDB | SegmentDescriptorFlags.SegmentDescriptorExecute | SegmentDescriptorFlags.SegmentDescriptorSystem);

    internal void SetCode64(uint @base, uint limit, long dpl) => Set(@base, limit, dpl,
        SegmentDescriptorFlags.SegmentDescriptorG | SegmentDescriptorFlags.SegmentDescriptorLong |
        SegmentDescriptorFlags.SegmentDescriptorExecute | SegmentDescriptorFlags.SegmentDescriptorSystem);

    internal void SetData(uint @base, uint limit, long dpl) => Set(@base, limit, dpl,
        SegmentDescriptorFlags.SegmentDescriptorWrite | SegmentDescriptorFlags.SegmentDescriptorSystem);

    /// <summary>Sets the upper half of a 16-byte system descriptor.</summary>
    internal void SetHi(uint @base)
    {
        Bits0 = @base;
        Bits1 = 0;
    }

    public readonly bool Equals(SegmentDescriptor other) => Bits0 == other.Bits0 && Bits1 == other.Bits1;

    public override readonly bool Equals(object? obj) => obj is SegmentDescriptor d && Equals(d);

    public override readonly int GetHashCode() => HashCode.Combine(Bits0, Bits1);
}

/// <summary>A 64-bit interrupt or trap gate (Gate64).</summary>
[StructLayout(LayoutKind.Sequential, Size = 16)]
public struct Gate64 : IEquatable<Gate64>
{
    internal uint Bits0;
    internal uint Bits1;
    internal uint Bits2;
    internal uint Bits3;

    public readonly uint Word(int i) => i switch { 0 => Bits0, 1 => Bits1, 2 => Bits2, 3 => Bits3, _ => throw new IndexOutOfRangeException() };

    internal void SetInterrupt(ushort cs, ulong rip, long dpl, long ist)
    {
        Bits0 = ((uint)cs << 16) | ((uint)rip & 0xFFFF);
        Bits1 = ((uint)rip & 0xFFFF0000) | (uint)SegmentDescriptorFlags.SegmentDescriptorPresent | ((uint)dpl << 13) | (14 << 8) | ((uint)ist & 0x7);
        Bits2 = (uint)(rip >> 32);
    }

    internal void SetTrap(ushort cs, ulong rip, long dpl, long ist)
    {
        SetInterrupt(cs, rip, dpl, ist);
        Bits1 |= 1 << 8;
    }

    public readonly bool Equals(Gate64 other) => Bits0 == other.Bits0 && Bits1 == other.Bits1 && Bits2 == other.Bits2 && Bits3 == other.Bits3;

    public override readonly bool Equals(object? obj) => obj is Gate64 g && Equals(g);

    public override readonly int GetHashCode() => HashCode.Combine(Bits0, Bits1, Bits2, Bits3);
}

/// <summary>The 64-bit task state segment (TaskState64): field offsets in its 104 bytes.</summary>
public static class TaskState64
{
    public const int Size = 104;
    public const int Rsp0Lo = 4;
    public const int Rsp1Lo = 12;
    public const int Rsp2Lo = 20;
    public const int Ist1Lo = 36;
    public const int Ist2Lo = 44;
    public const int Ist3Lo = 52;
    public const int Ist4Lo = 60;
    public const int Ist5Lo = 68;
    public const int Ist6Lo = 76;
    public const int Ist7Lo = 84;
    public const int IoPerm = 102;
}

/// <summary>
/// The Go layouts that the entry assembly depends on: CPU, CPUArchState, and
/// kernelEntry offsets (the +checkoffset values of entry_amd64.s).
/// </summary>
public static class Layout
{
    public const int CpuArchState = 16;
    public const int CpuRegisters = 72;
    public const int CpuFpuState = 288;
    public const int CpuHooks = 312;

    public const int ArchErrorCode = 16;
    public const int ArchErrorType = 24;
    public const int ArchVector = 32;
    public const int ArchFaultAddr = 40;
    public const int ArchKernelEntry = 48;
    public const int ArchAppGsBase = 56;
    public const int ArchHasXSAVE = 64;
    public const int ArchHasXSAVEOPT = 65;
    public const int ArchHasFSGSBASE = 66;
    public const int ArchXcr0Eax = 68;

    public const int EntrySize = 1168;
    public const int EntryStack = 0;
    public const int EntryStackSize = 256;
    public const int EntryScratch0 = 256;
    public const int EntryStackTop = 264;
    public const int EntryCpuSelf = 272;
    public const int EntryKernelCR3 = 280;
    public const int EntryEnableVMCALL = 288;
    public const int EntryGdt = 296;
    public const int EntryTss = 552;
    public const int EntryNmiStack = 656;
    public const int EntryDebugStack = 912;

    /// <summary>The size of the NMI and debug exception stacks (paranoidStackSize).</summary>
    public const int ParanoidStackSize = 256;

    /// <summary>The size of the IDT (idt64).</summary>
    public const int IdtSize = 4096;
}

/// <summary>Kernel hooks for system calls and exceptions taken in kernel mode (Hooks).</summary>
public interface IHooks
{
    void KernelSyscall();

    void KernelException(Vector vector);
}

/// <summary>Package state and functions of ring0 on amd64.</summary>
public static class Ring0
{
    // Indexes into the GDT.
    internal const int SegKcode = 2;
    internal const int SegKdata = 3;
    internal const int SegUcode32 = 4;
    internal const int SegUdata = 5;
    internal const int SegUcode64 = 6;
    internal const int SegTss = 7;
    internal const int SegTssHi = 8;
    internal const int SegLast = 9;

    public const ushort Kcode = SegKcode << 3;
    public const ushort Kdata = SegKdata << 3;
    public const ushort Ucode32 = (SegUcode32 << 3) | 3;
    public const ushort Udata = (SegUdata << 3) | 3;
    public const ushort Ucode64 = (SegUcode64 << 3) | 3;
    public const ushort Tss = SegTss << 3;

    internal const ulong CR0_PE = 1 << 0;
    internal const ulong CR0_ET = 1 << 4;
    internal const ulong CR0_NE = 1 << 5;
    internal const ulong CR0_AM = 1 << 18;
    internal const ulong CR0_PG = 1UL << 31;

    internal const ulong CR4_PSE = 1 << 4;
    internal const ulong CR4_PAE = 1 << 5;
    internal const ulong CR4_PGE = 1 << 7;
    internal const ulong CR4_OSFXSR = 1 << 9;
    internal const ulong CR4_OSXMMEXCPT = 1 << 10;
    internal const ulong CR4_UMIP = 1 << 11;
    internal const ulong CR4_LA57 = 1 << 12;
    internal const ulong CR4_FSGSBASE = 1 << 16;
    internal const ulong CR4_PCIDE = 1 << 17;
    internal const ulong CR4_OSXSAVE = 1 << 18;
    internal const ulong CR4_SMEP = 1 << 20;
    internal const ulong CR4_SMAP = 1 << 21;

    internal const ulong RFLAGS_AC = 1 << 18;
    internal const ulong RFLAGS_NT = 1 << 14;
    internal const ulong RFLAGS_IOPL0 = 1 << 12;
    internal const ulong RFLAGS_IOPL1 = 1 << 13;
    internal const ulong RFLAGS_IOPL = RFLAGS_IOPL0 | RFLAGS_IOPL1;
    internal const ulong RFLAGS_DF = 1 << 10;
    internal const ulong RFLAGS_IF = 1 << 9;
    internal const ulong RFLAGS_STEP = 1 << 8;
    internal const ulong RFLAGS_RESERVED = 1 << 1;

    internal const ulong EFER_SCE = 0x001;
    internal const ulong EFER_LME = 0x100;
    internal const ulong EFER_LMA = 0x400;
    internal const ulong EFER_NX = 0x800;

    /// <summary>Flags always set in the kernel.</summary>
    public const ulong KernelFlagsSet = RFLAGS_RESERVED;

    /// <summary>Flags always set in user mode; IOPL0 marks user mode.</summary>
    public const ulong UserFlagsSet = RFLAGS_RESERVED | RFLAGS_IF | RFLAGS_IOPL0;

    /// <summary>Flags always clear in the kernel.</summary>
    public const ulong KernelFlagsClear = RFLAGS_STEP | RFLAGS_IF | RFLAGS_IOPL | RFLAGS_AC | RFLAGS_NT;

    /// <summary>Flags always clear in user mode.</summary>
    public const ulong UserFlagsClear = RFLAGS_NT | RFLAGS_IOPL1;

    public const uint SyscallExit = 0x3c;
    public const uint SyscallExitGroup = 0xe7;
    public const uint SyscallRedPill = ~0u;

    /// <summary>The amd64 page size (hostarch.PageSize).</summary>
    internal const ulong PageSize = 4096;

    /// <summary>The number of interrupt vectors (_NR_INTERRUPTS).</summary>
    internal const int NrInterrupts = 0x100;

    // Interrupt stack table indexes.
    internal const long IstDefault = 1;
    internal const long IstNMI = 2;
    internal const long IstDebug = 3;

    /// <summary>The vectors with an entry handler, the keys of Go's handlers map.</summary>
    public static readonly Vector[] HandlerVectors =
    [
        Vector.DivideByZero, Vector.Debug, Vector.NMI, Vector.Breakpoint, Vector.Overflow, Vector.BoundRangeExceeded,
        Vector.InvalidOpcode, Vector.DeviceNotAvailable, Vector.DoubleFault, Vector.CoprocessorSegmentOverrun,
        Vector.InvalidTSS, Vector.SegmentNotPresent, Vector.StackSegmentFault, Vector.GeneralProtectionFault,
        Vector.PageFault, Vector.X87FloatingPointException, Vector.AlignmentCheck, Vector.MachineCheck,
        Vector.SIMDFloatingPointException, Vector.VirtualizationException, Vector.SecurityException, Vector.SyscallInt80,
    ];

    /// <summary>Bits of the virtual address space; set by Init.</summary>
    public static ulong VirtualAddressBits;

    /// <summary>Bits of the physical address space; Init sets it only when it is 0.</summary>
    public static ulong PhysicalAddressBits;

    /// <summary>The size of user space; set by Init.</summary>
    public static ulong UserspaceSize;

    /// <summary>The largest user address; set by Init.</summary>
    public static ulong MaximumUserAddress;

    /// <summary>The first kernel address; set by Init.</summary>
    public static ulong KernelStartAddress;

    internal static bool HasSMEP;
    internal static bool HasSMAP;
    internal static bool HasUMIP;
    internal static bool HasPCID;
    internal static bool HasXSAVEOPT;
    internal static bool HasXSAVE;
    internal static bool HasFSGSBASE;
    internal static bool HasLA57;
    internal static ulong ValidXCR0Mask;
    internal static ulong LocalXCR0;

    /// <summary>
    /// Reads an extended control register (xgetbv). .NET cannot execute
    /// XGETBV, so the default throws; hosts and tests install a reader.
    /// </summary>
    public static Func<ulong, ulong> XGetBv = static _ => throw new PlatformNotSupportedException("xgetbv is not available");

    public static SegmentDescriptor UserCodeSegment32;
    public static SegmentDescriptor UserDataSegment;
    public static SegmentDescriptor UserCodeSegment64;
    public static SegmentDescriptor KernelCodeSegment;
    public static SegmentDescriptor KernelDataSegment;

    static Ring0()
    {
        KernelCodeSegment.SetCode64(0, 0, 0);
        KernelDataSegment.SetData(0, 0xffffffff, 0);
        UserCodeSegment32.SetCode64(0, 0, 3);
        UserDataSegment.SetData(0, 0xffffffff, 3);
        UserCodeSegment64.SetCode64(0, 0, 3);
    }

    /// <summary>Reports whether rflags belong to kernel mode (IsKernelFlags).</summary>
    public static bool IsKernelFlags(ulong rflags) => (rflags & RFLAGS_IOPL0) == 0;

    /// <summary>Reports whether addr is canonical (IsCanonical).</summary>
    public static bool IsCanonical(ulong addr) => addr <= 0x00007fffffffffff || addr >= 0xffff800000000000;

    /// <summary>Sets the address space globals and feature flags from fs (Init).</summary>
    public static void Init(FeatureSet fs)
    {
        VirtualAddressBits = fs.VirtualAddressBits();
        if (!fs.HasFeature(Feature.X86FeatureLA57) && VirtualAddressBits > 48)
        {
            VirtualAddressBits = 48;
        }
        if (PhysicalAddressBits == 0)
        {
            PhysicalAddressBits = fs.PhysicalAddressBits();
        }
        SetUserspace();
        HasSMEP = fs.HasFeature(Feature.X86FeatureSMEP);
        HasSMAP = fs.HasFeature(Feature.X86FeatureSMAP);
        HasUMIP = fs.HasFeature(Feature.X86FeatureUMIP);
        HasPCID = fs.HasFeature(Feature.X86FeaturePCID);
        HasXSAVEOPT = fs.UseXsaveopt();
        HasXSAVE = fs.UseXsave();
        HasFSGSBASE = fs.HasFeature(Feature.X86FeatureFSGSBase);
        HasLA57 = fs.HasFeature(Feature.X86FeatureLA57);
        ValidXCR0Mask = fs.ValidXCR0Mask();
        if (HasXSAVE)
        {
            const ulong xcr0DisabledMask = (1 << 9) | (1 << 17) | (1 << 18);
            LocalXCR0 = XGetBv(0) & ~xcr0DisabledMask;
        }
    }

    /// <summary>Init with the host feature set (InitDefault).</summary>
    public static void InitDefault()
    {
        X86.Initialize();
        Init(X86.HostFeatureSet());
    }

    /// <summary>Drops 5-level paging (DisableLA57).</summary>
    public static void DisableLA57()
    {
        HasLA57 = false;
        if (VirtualAddressBits > 48)
        {
            VirtualAddressBits = 48;
            SetUserspace();
        }
    }

    private static void SetUserspace()
    {
        // Go shifts a uintptr; a count of 64 or more gives 0.
        UserspaceSize = VirtualAddressBits - 1 >= 64 ? 0 : 1UL << (int)(VirtualAddressBits - 1);
        MaximumUserAddress = (UserspaceSize - 1) & ~(PageSize - 1);
        KernelStartAddress = ~0UL - (UserspaceSize - 1);
    }

    /// <summary>The kernel virtual address of a host address (kernelAddr).</summary>
    public static ulong KernelAddr(ulong hostAddr) => KernelStartAddress | hostAddr;

    /// <summary>The kernel virtual address of a function (kernelFunc).</summary>
    public static ulong KernelFunc(ulong fn) => KernelStartAddress | fn;

    /// <summary>Halts the CPU (Halt). Guest-only code; .NET cannot run it.</summary>
    public static void Halt() => throw new PlatformNotSupportedException("ring0.Halt runs only in the guest");
}

/// <summary>Page-aligned pinned memory with a stable host address.</summary>
internal sealed class PinnedPages
{
    private readonly byte[] _array;
    private readonly int _offset;

    public PinnedPages(int size)
    {
        int page = (int)Ring0.PageSize;
        _array = GC.AllocateArray<byte>(size + page, pinned: true);
        ulong addr = (ulong)Marshal.UnsafeAddrOfPinnedArrayElement(_array, 0);
        _offset = (int)((ulong)page - (addr & ((ulong)page - 1))) & (page - 1);
        Size = size;
    }

    public int Size { get; }

    public ulong Address => (ulong)Marshal.UnsafeAddrOfPinnedArrayElement(_array, _offset);

    public Memory<byte> Memory => _array.AsMemory(_offset, Size);

    public Span<byte> Span => _array.AsSpan(_offset, Size);
}

/// <summary>The kernel: page tables and the IDT and per-CPU entries (Kernel).</summary>
public sealed class Kernel
{
    /// <summary>The kernel page tables; must be provided.</summary>
    public PageTablesT? PageTables;

    private PinnedPages? _entries;
    private int _entryCount;
    private PinnedPages? _idt;

    /// <summary>
    /// Allocates per-CPU entries and the IDT (Init). handlers maps each
    /// vector of Ring0.HandlerVectors to its guest handler address; Go takes
    /// these from its assembly.
    /// </summary>
    public void Init(long maxCPUs, IReadOnlyDictionary<Vector, ulong> handlers)
    {
        // Go pads the entry slice until it is page aligned and at least a
        // page long; pinned pages give the alignment directly.
        int minEntries = (int)((Ring0.PageSize + Layout.EntrySize - 1) / Layout.EntrySize);
        _entryCount = (int)Math.Max(maxCPUs, minEntries);
        _entries = new PinnedPages(_entryCount * Layout.EntrySize);
        _idt = new PinnedPages(Layout.IdtSize);

        Span<Gate64> idt = IDTGates;
        foreach ((Vector v, ulong handler) in handlers)
        {
            // Breakpoint and Overflow may be raised from every privilege
            // level. Every trap uses the interrupt stack; NMIs and debug
            // exceptions have their own.
            long dpl = v is Vector.Breakpoint or Vector.Overflow ? 3 : 0;
            long ist = v switch
            {
                Vector.NMI => Ring0.IstNMI,
                Vector.Debug => Ring0.IstDebug,
                _ => Ring0.IstDefault,
            };
            idt[(int)v].SetInterrupt(Ring0.Kcode, Ring0.KernelFunc(handler), dpl, ist);
        }
    }

    /// <summary>The interrupt descriptor table (globalIDT).</summary>
    public Span<Gate64> IDTGates => MemoryMarshal.Cast<byte, Gate64>(_idt!.Span);

    internal ulong IDTAddress => _idt!.Address;

    internal int EntryCount => _entryCount;

    internal Memory<byte> Entry(int cpuID) => _entries!.Memory.Slice(cpuID * Layout.EntrySize, Layout.EntrySize);

    internal ulong EntryAddress(int cpuID) => _entries!.Address + (ulong)(cpuID * Layout.EntrySize);

    /// <summary>The host regions to map into the guest: page-rounded start to end (EntryRegions).</summary>
    public Dictionary<ulong, ulong> EntryRegions()
    {
        ulong page = Ring0.PageSize;
        var regions = new Dictionary<ulong, ulong>();
        ulong addr = _entries!.Address;
        ulong size = (ulong)(Layout.EntrySize * _entryCount);
        regions[addr & ~(page - 1)] = (addr + size + page - 1) & ~(page - 1);
        addr = _idt!.Address;
        regions[addr & ~(page - 1)] = (addr + Layout.IdtSize + page - 1) & ~(page - 1);
        return regions;
    }
}

/// <summary>Options for a switch to user mode (SwitchOpts).</summary>
public struct SwitchOpts
{
    public PtraceRegs Registers;
    public FpuState FloatingPointState;
    public PageTablesT? PageTables;
    public bool Flush;
    public bool FullRestore;

    /// <summary>The application PCID; zero forces a flush.</summary>
    public ushort UserPCID;

    /// <summary>The kernel PCID; zero forces a flush.</summary>
    public ushort KernelPCID;
}

/// <summary>
/// A virtual CPU (CPU). Go lays the CPU out for its assembly; here the CPU is
/// a class, and only its kernel entry lives in guest-visible memory. The
/// entry's cpuSelf slot stays 0.
/// </summary>
public sealed class CPU
{
    private sealed class DefaultHooks : IHooks
    {
        public void KernelSyscall() => Ring0.Halt();

        public void KernelException(Vector vector) => Ring0.Halt();
    }

    private Kernel _kernel = null!;
    private Memory<byte> _entry;
    private ulong _entryAddr;
    private ulong _errorCode;
    private ulong _errorType;
    private ulong _vector;
    private ulong _faultAddr;
    private PtraceRegs _registers;
    private FpuState _floatingPointState;
    private IHooks _hooks = null!;

    internal ulong AppGsBase;
    internal bool HasXSAVE;
    internal bool HasXSAVEOPT;
    internal bool HasFSGSBASE;
    internal uint Xcr0Eax;

    /// <summary>The register set for kernel system calls and exceptions (Registers).</summary>
    public ref PtraceRegs Registers() => ref _registers;

    /// <summary>The floating point state (FloatingPointState).</summary>
    public FpuState FloatingPointState() => _floatingPointState;

    private Span<byte> E => _entry.Span;

    /// <summary>The kernel entry of this CPU, as the guest sees it.</summary>
    public Memory<byte> KernelEntry => _entry;

    internal Span<SegmentDescriptor> GdtSpan => MemoryMarshal.Cast<byte, SegmentDescriptor>(E.Slice(Layout.EntryGdt, 32 * 8));

    /// <summary>Initializes the CPU for kernel k (Init).</summary>
    public void Init(Kernel k, long cpuID, IHooks? hooks)
    {
        _kernel = k;
        InitArch((int)cpuID);
        _floatingPointState = Gvx.Sentry.Arch.Fpu.Amd64.Fpu.NewState();
        _hooks = hooks ?? new DefaultHooks();
    }

    private void InitArch(int cpuID)
    {
        _entry = _kernel.Entry(cpuID);
        _entryAddr = _kernel.EntryAddress(cpuID);
        Span<SegmentDescriptor> gdt = GdtSpan;

        // Null segment, then the kernel and user segments.
        gdt[0].SetNull();
        gdt[Ring0.SegKcode] = Ring0.KernelCodeSegment;
        gdt[Ring0.SegKdata] = Ring0.KernelDataSegment;
        gdt[Ring0.SegUcode32] = Ring0.UserCodeSegment32;
        gdt[Ring0.SegUdata] = Ring0.UserDataSegment;
        gdt[Ring0.SegUcode64] = Ring0.UserCodeSegment64;

        // The task segment spans two entries.
        (ulong tssBase, ushort tssLimit, _) = TSS();
        gdt[Ring0.SegTss].Set((uint)tssBase, tssLimit, 0,
            SegmentDescriptorFlags.SegmentDescriptorPresent | SegmentDescriptorFlags.SegmentDescriptorAccess |
            SegmentDescriptorFlags.SegmentDescriptorWrite | SegmentDescriptorFlags.SegmentDescriptorExecute);
        gdt[Ring0.SegTssHi].SetHi((uint)(tssBase >> 32));

        // The kernel stack pointer in the TSS (virtual address).
        ulong stackAddr = StackTop();
        SetU64(Layout.EntryStackTop, stackAddr);
        SetTss64(TaskState64.Rsp0Lo, stackAddr);
        SetTss64(TaskState64.Ist1Lo, stackAddr);

        // The NMI and debug exception stacks. The expected kernel GS base
        // sits right above the top of each.
        ulong gsBase = Ring0.KernelAddr(_entryAddr);
        SetTss64(TaskState64.Ist2Lo, ParanoidStackTop(Layout.EntryNmiStack, gsBase));
        SetTss64(TaskState64.Ist3Lo, ParanoidStackTop(Layout.EntryDebugStack, gsBase));

        // An I/O bitmap base beyond the TSS blocks every I/O port.
        BinaryPrimitives.WriteUInt16LittleEndian(E[(Layout.EntryTss + TaskState64.IoPerm)..], (ushort)(tssLimit + 1));

        // Permanent kernel segments and mandatory flags.
        _registers.Cs = Ring0.Kcode;
        _registers.Ds = Ring0.Kdata;
        _registers.Es = Ring0.Kdata;
        _registers.Ss = Ring0.Kdata;
        _registers.Fs = Ring0.Kdata;
        _registers.Gs = Ring0.Kdata;
        _registers.Eflags = Ring0.KernelFlagsSet;

        HasXSAVE = Ring0.HasXSAVE;
        HasXSAVEOPT = Ring0.HasXSAVEOPT;
        HasFSGSBASE = Ring0.HasFSGSBASE;

        // XCR0 follows the host, without the deprecated MPX bits.
        if (Ring0.HasXSAVE)
        {
            Xcr0Eax = (uint)(Ring0.LocalXCR0 & ~(X86.XSAVEFeatureBNDCSR | X86.XSAVEFeatureBNDREGS));
        }
    }

    /// <summary>
    /// Writes gsBase in the 16-byte aligned slot below the top of a paranoid
    /// stack and returns the slot's kernel address (paranoidStackTop).
    /// </summary>
    private ulong ParanoidStackTop(int stackOffset, ulong gsBase)
    {
        ulong @base = _entryAddr + (ulong)stackOffset;
        ulong top = (@base + Layout.ParanoidStackSize - 8) & ~15UL;
        BinaryPrimitives.WriteUInt64LittleEndian(E[(stackOffset + (int)(top - @base))..], gsBase);
        return Ring0.KernelAddr(top);
    }

    private void SetU64(int off, ulong v) => BinaryPrimitives.WriteUInt64LittleEndian(E[off..], v);

    private void SetTss64(int off, ulong v)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(E[(Layout.EntryTss + off)..], (uint)v);
        BinaryPrimitives.WriteUInt32LittleEndian(E[(Layout.EntryTss + off + 4)..], (uint)(v >> 32));
    }

    internal ulong Tss64(int off) =>
        BinaryPrimitives.ReadUInt32LittleEndian(E[(Layout.EntryTss + off)..]) | ((ulong)BinaryPrimitives.ReadUInt32LittleEndian(E[(Layout.EntryTss + off + 4)..]) << 32);

    internal ushort IoPerm => BinaryPrimitives.ReadUInt16LittleEndian(E[(Layout.EntryTss + TaskState64.IoPerm)..]);

    internal ulong EntryAddress => _entryAddr;

    internal ulong StackTopSlot => BinaryPrimitives.ReadUInt64LittleEndian(E[Layout.EntryStackTop..]);

    /// <summary>The top of the interrupt stack (StackTop).</summary>
    public ulong StackTop() => Ring0.KernelAddr(_entryAddr + Layout.EntryStack) + Layout.EntryStackSize;

    /// <summary>
    /// The IDT base and limit (IDT). Go computes the limit as
    /// binary.Size(&amp;globalIDT) - 1, where globalIDT is a pointer, so
    /// binary.Size returns -1 and the limit is 65534, not 4095. This keeps
    /// Go's value.
    /// </summary>
    public (ulong Base, ushort Limit) IDT() => (Ring0.KernelAddr(_kernel.IDTAddress), unchecked((ushort)(-1 - 1)));

    /// <summary>The GDT base and limit (GDT).</summary>
    public (ulong Base, ushort Limit) GDT() => (Ring0.KernelAddr(_entryAddr + Layout.EntryGdt), (8 * Ring0.SegLast) - 1);

    /// <summary>The TSS base, limit, and descriptor index in the GDT (TSS).</summary>
    public (ulong Base, ushort Limit, int Descriptor) TSS() => (Ring0.KernelAddr(_entryAddr + Layout.EntryTss), TaskState64.Size - 1, Ring0.SegTss);

    public ulong CR0() => Ring0.CR0_PE | Ring0.CR0_PG | Ring0.CR0_AM | Ring0.CR0_ET | Ring0.CR0_NE;

    public ulong CR4()
    {
        ulong cr4 = Ring0.CR4_PAE | Ring0.CR4_PSE | Ring0.CR4_PGE | Ring0.CR4_OSFXSR | Ring0.CR4_OSXMMEXCPT;
        if (Ring0.HasPCID)
        {
            cr4 |= Ring0.CR4_PCIDE;
        }
        if (Ring0.HasXSAVE)
        {
            cr4 |= Ring0.CR4_OSXSAVE;
        }
        if (Ring0.HasSMEP)
        {
            cr4 |= Ring0.CR4_SMEP;
        }
        if (Ring0.HasSMAP)
        {
            cr4 |= Ring0.CR4_SMAP;
        }
        if (Ring0.HasFSGSBASE)
        {
            cr4 |= Ring0.CR4_FSGSBASE;
        }
        if (Ring0.HasUMIP)
        {
            cr4 |= Ring0.CR4_UMIP;
        }
        if (Ring0.HasLA57)
        {
            cr4 |= Ring0.CR4_LA57;
        }
        return cr4;
    }

    public ulong EFER() => Ring0.EFER_LME | Ring0.EFER_LMA | Ring0.EFER_SCE | Ring0.EFER_NX;

    /// <summary>The last error code and whether it came from user mode (ErrorCode).</summary>
    public (ulong Value, bool User) ErrorCode() => (_errorCode, _errorType != 0);

    /// <summary>Clears the error code, marking user mode (ClearErrorCode).</summary>
    public void ClearErrorCode()
    {
        _errorCode = 0;
        _errorType = 1;
    }

    /// <summary>
    /// Records an exit from the guest. Go's entry assembly writes these
    /// fields; a host-side exit decoder calls this instead.
    /// </summary>
    internal void RecordException(ulong vector, ulong errorCode, bool user, ulong faultAddr)
    {
        _vector = vector;
        _errorCode = errorCode;
        _errorType = user ? 1UL : 0;
        _faultAddr = faultAddr;
    }

    /// <summary>The vector of the last exception (Vector).</summary>
    public ulong Vector() => _vector;

    /// <summary>The CR2 value of the last fault (FaultAddr).</summary>
    public ulong FaultAddr() => _faultAddr;

    internal ulong EnableVMCALLValue => BinaryPrimitives.ReadUInt64LittleEndian(E[Layout.EntryEnableVMCALL..]);

    public void EnableVMCALL() => SetU64(Layout.EntryEnableVMCALL, 1);

    public void DisableVMCALL() => SetU64(Layout.EntryEnableVMCALL, 0);

    /// <summary>Touches the first and last IDT entries (PrefaultIDT).</summary>
    public uint PrefaultIDT()
    {
        Span<Gate64> idt = _kernel.IDTGates;
        return idt[0].Bits0 + idt[Ring0.NrInterrupts - 1].Bits3;
    }

    internal void KernelSyscall() => _hooks.KernelSyscall();

    internal void KernelException(Vector vector) => _hooks.KernelException(vector);
}
