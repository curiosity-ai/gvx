// Port of pkg/sentry/platform/kvm/kvm_const.go, kvm_const_amd64.go, the
// structures of kvm.go, kvm_amd64.go, and ioeventfd.go, and the cpuidEntries
// methods of kvm_amd64.go. Structures that cross the ioctl boundary are
// explicit-layout structs with the kernel's byte layout.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Cpuid.Amd64;
using Gvx.Ring0.Amd64;

namespace Gvx.Sentry.Platform.Kvm;

/// <summary>KVM ioctl numbers and constants (kvm_const.go).</summary>
public static class KvmConst
{
    public const ulong KVM_CREATE_VM = 0xae01;
    public const ulong KVM_GET_VCPU_MMAP_SIZE = 0xae04;
    public const ulong KVM_CREATE_VCPU = 0xae41;
    public const ulong KVM_SET_TSS_ADDR = 0xae47;
    public const ulong KVM_RUN = 0xae80;
    public const ulong KVM_NMI = 0xae9a;
    public const ulong KVM_CHECK_EXTENSION = 0xae03;
    public const ulong KVM_GET_TSC_KHZ = 0xaea3;
    public const ulong KVM_SET_TSC_KHZ = 0xaea2;
    public const ulong KVM_INTERRUPT = 0x4004ae86;
    public const ulong KVM_SET_MSRS = 0x4008ae89;
    public const ulong KVM_SET_USER_MEMORY_REGION = 0x4020ae46;
    public const ulong KVM_IOEVENTFD = 0x4040ae79;
    public const ulong KVM_SET_REGS = 0x4090ae82;
    public const ulong KVM_SET_SREGS = 0x4138ae84;
    public const ulong KVM_GET_MSRS = 0xc008ae88;
    public const ulong KVM_GET_REGS = 0x8090ae81;
    public const ulong KVM_GET_SREGS = 0x8138ae83;
    public const ulong KVM_GET_SUPPORTED_CPUID = 0xc008ae05;
    public const ulong KVM_SET_CPUID2 = 0x4008ae90;
    public const ulong KVM_SET_SIGNAL_MASK = 0x4004ae8b;
    public const ulong KVM_GET_VCPU_EVENTS = 0x8040ae9f;
    public const ulong KVM_SET_VCPU_EVENTS = 0x4040aea0;
    public const ulong KVM_SET_DEVICE_ATTR = 0x4018aee1;
    public const ulong KVM_ENABLE_CAP = 0x4068aea3;

    public const uint KVM_EXIT_EXCEPTION = 0x1;
    public const uint KVM_EXIT_IO = 0x2;
    public const uint KVM_EXIT_HYPERCALL = 0x3;
    public const uint KVM_EXIT_DEBUG = 0x4;
    public const uint KVM_EXIT_HLT = 0x5;
    public const uint KVM_EXIT_MMIO = 0x6;
    public const uint KVM_EXIT_IRQ_WINDOW_OPEN = 0x7;
    public const uint KVM_EXIT_SHUTDOWN = 0x8;
    public const uint KVM_EXIT_FAIL_ENTRY = 0x9;
    public const uint KVM_EXIT_INTERNAL_ERROR = 0x11;
    public const uint KVM_EXIT_SYSTEM_EVENT = 0x18;
    public const uint KVM_EXIT_ARM_NISV = 0x1c;

    public const ulong KVM_CAP_MAX_MEMSLOTS = 0x0a;
    public const ulong KVM_CAP_MAX_VCPUS = 0x42;
    public const ulong KVM_CAP_VCPU_EVENTS = 0x29;
    public const ulong KVM_CAP_TSC_CONTROL = 0x3c;

    public const int KVM_NR_MEMSLOTS = 0x100;
    public const int KVM_NR_VCPUS = 0xff;
    public const int KVM_NR_INTERRUPTS = 0x100;
    public const int KVM_NR_CPUID_ENTRIES = 0x100;

    public const uint KVM_MEM_LOG_DIRTY_PAGES = 1;
    public const uint KVM_MEM_READONLY = 1 << 1;
    public const uint KVM_MEM_FLAGS_NONE = 0;

    public const uint KVM_IOEVENTFD_FLAG_DEASSIGN = 1 << 2;

    public const int KVM_HYPERCALL_VMEXIT = 0;
    public const int KVM_HYPERCALL_MAX = 1;

    // kvm_const_amd64.go.
    public const uint KVM_VCPU_TSC_CTRL = 0;
    public const ulong KVM_VCPU_TSC_OFFSET = 0;

    // kvm_amd64.go.
    public const uint KVM_VCPUEVENT_VALID_SHADOW = 0x00000004;
}

/// <summary>A region of physical memory (userMemoryRegion, kvm_userspace_memory_region).</summary>
[StructLayout(LayoutKind.Explicit, Size = 32)]
public struct UserMemoryRegion
{
    [FieldOffset(0)] public uint Slot;
    [FieldOffset(4)] public uint Flags;
    [FieldOffset(8)] public ulong GuestPhysAddr;
    [FieldOffset(16)] public ulong MemorySize;
    [FieldOffset(24)] public ulong UserspaceAddr;
}

/// <summary>General registers of a vCPU (userRegs, kvm_regs).</summary>
[StructLayout(LayoutKind.Explicit, Size = 144)]
public struct UserRegs
{
    [FieldOffset(0)] public ulong RAX;
    [FieldOffset(8)] public ulong RBX;
    [FieldOffset(16)] public ulong RCX;
    [FieldOffset(24)] public ulong RDX;
    [FieldOffset(32)] public ulong RSI;
    [FieldOffset(40)] public ulong RDI;
    [FieldOffset(48)] public ulong RSP;
    [FieldOffset(56)] public ulong RBP;
    [FieldOffset(64)] public ulong R8;
    [FieldOffset(72)] public ulong R9;
    [FieldOffset(80)] public ulong R10;
    [FieldOffset(88)] public ulong R11;
    [FieldOffset(96)] public ulong R12;
    [FieldOffset(104)] public ulong R13;
    [FieldOffset(112)] public ulong R14;
    [FieldOffset(120)] public ulong R15;
    [FieldOffset(128)] public ulong RIP;
    [FieldOffset(136)] public ulong RFLAGS;
}

/// <summary>A segment register (segment, kvm_segment).</summary>
[StructLayout(LayoutKind.Explicit, Size = 24)]
public struct Segment
{
    [FieldOffset(0)] public ulong Base;
    [FieldOffset(8)] public uint Limit;
    [FieldOffset(12)] public ushort Selector;
    [FieldOffset(14)] public byte Typ;
    [FieldOffset(15)] public byte Present;
    [FieldOffset(16)] public byte DPL;
    [FieldOffset(17)] public byte DB;
    [FieldOffset(18)] public byte S;
    [FieldOffset(19)] public byte L;
    [FieldOffset(20)] public byte G;
    [FieldOffset(21)] public byte AVL;
    [FieldOffset(22)] public byte Unusable;

    /// <summary>Marks the segment unusable (Clear).</summary>
    public void Clear() => this = new Segment { Unusable = 1 };

    private static byte ToBool(SegmentDescriptorFlags x) => x != 0 ? (byte)1 : (byte)0;

    /// <summary>Loads the segment from a descriptor and selector (Load).</summary>
    public void Load(in SegmentDescriptor d, ushort sel)
    {
        SegmentDescriptorFlags flag = d.Flags();
        if ((flag & SegmentDescriptorFlags.SegmentDescriptorPresent) == 0)
        {
            Clear();
            return;
        }
        Base = d.Base();
        Limit = d.Limit();
        Typ = (byte)((((uint)flag >> 8) & 0xF) | 1);
        S = ToBool(flag & SegmentDescriptorFlags.SegmentDescriptorSystem);
        DPL = (byte)d.DPL();
        Present = ToBool(flag & SegmentDescriptorFlags.SegmentDescriptorPresent);
        AVL = ToBool(flag & SegmentDescriptorFlags.SegmentDescriptorAVL);
        L = ToBool(flag & SegmentDescriptorFlags.SegmentDescriptorLong);
        DB = ToBool(flag & SegmentDescriptorFlags.SegmentDescriptorDB);
        G = ToBool(flag & SegmentDescriptorFlags.SegmentDescriptorG);
        if (L != 0)
        {
            Limit = 0xffffffff;
        }
        Unusable = 0;
        Selector = sel;
    }
}

/// <summary>A descriptor table register (descriptor, kvm_dtable).</summary>
[StructLayout(LayoutKind.Explicit, Size = 16)]
public struct Descriptor
{
    [FieldOffset(0)] public ulong Base;
    [FieldOffset(8)] public ushort Limit;
}

/// <summary>System registers of a vCPU (systemRegs, kvm_sregs).</summary>
[StructLayout(LayoutKind.Explicit, Size = 312)]
public struct SystemRegs
{
    [FieldOffset(0)] public Segment CS;
    [FieldOffset(24)] public Segment DS;
    [FieldOffset(48)] public Segment ES;
    [FieldOffset(72)] public Segment FS;
    [FieldOffset(96)] public Segment GS;
    [FieldOffset(120)] public Segment SS;
    [FieldOffset(144)] public Segment TR;
    [FieldOffset(168)] public Segment LDT;
    [FieldOffset(192)] public Descriptor GDT;
    [FieldOffset(208)] public Descriptor IDT;
    [FieldOffset(224)] public ulong CR0;
    [FieldOffset(232)] public ulong CR2;
    [FieldOffset(240)] public ulong CR3;
    [FieldOffset(248)] public ulong CR4;
    [FieldOffset(256)] public ulong CR8;
    [FieldOffset(264)] public ulong EFER;
    [FieldOffset(272)] public ulong ApicBase;
}

/// <summary>One model-specific register (modelControlRegister, kvm_msr_entry).</summary>
[StructLayout(LayoutKind.Explicit, Size = 16)]
public struct ModelControlRegister
{
    [FieldOffset(0)] public uint Index;
    [FieldOffset(8)] public ulong Data;
}

/// <summary>Sixteen MSR entries.</summary>
[InlineArray(16)]
public struct ModelControlRegisterArray
{
    private ModelControlRegister _e;
}

/// <summary>A set of MSRs (modelControlRegisters, kvm_msrs).</summary>
[StructLayout(LayoutKind.Explicit, Size = 264)]
public struct ModelControlRegisters
{
    [FieldOffset(0)] public uint Nmsrs;
    [FieldOffset(8)] public ModelControlRegisterArray Entries;
}

/// <summary>One CPUID entry (cpuidEntry, kvm_cpuid_entry2).</summary>
[StructLayout(LayoutKind.Explicit, Size = 40)]
public struct CpuidEntry
{
    [FieldOffset(0)] public uint Function;
    [FieldOffset(4)] public uint Index;
    [FieldOffset(8)] public uint Flags;
    [FieldOffset(12)] public uint Eax;
    [FieldOffset(16)] public uint Ebx;
    [FieldOffset(20)] public uint Ecx;
    [FieldOffset(24)] public uint Edx;

    public CpuidEntry(uint function, uint index, uint eax, uint ebx, uint ecx, uint edx)
    {
        Function = function;
        Index = index;
        Eax = eax;
        Ebx = ebx;
        Ecx = ecx;
        Edx = edx;
    }
}

/// <summary>
/// A CPUID table in kvm_cpuid2 layout (cpuidEntries): a count and 256
/// entries. It answers CPUID queries for ring0 and the feature checks.
/// </summary>
public sealed class CpuidEntries : IFunction, IChangeableSet
{
    /// <summary>The size of the kvm_cpuid2 structure with 256 entries.</summary>
    public const int Size = 8 + (KvmConst.KVM_NR_CPUID_ENTRIES * 40);

    /// <summary>The structure bytes.</summary>
    public readonly byte[] Bytes = new byte[Size];

    /// <summary>The entry count (nr).</summary>
    public uint Nr
    {
        get => MemoryMarshal.Read<uint>(Bytes);
        set => MemoryMarshal.Write(Bytes, in value);
    }

    /// <summary>The entries.</summary>
    public Span<CpuidEntry> Entries => MemoryMarshal.Cast<byte, CpuidEntry>(Bytes.AsSpan(8));

    /// <summary>Answers a query from the table (Query).</summary>
    public Out Query(In @in)
    {
        Span<CpuidEntry> e = Entries;
        for (int i = 0; i < (int)Nr; i++)
        {
            if (e[i].Function == @in.Eax && e[i].Index == @in.Ecx)
            {
                return new Out(e[i].Eax, e[i].Ebx, e[i].Ecx, e[i].Edx);
            }
        }
        return default;
    }

    /// <summary>Sets or adds the entry of in (Set).</summary>
    public void Set(In @in, Out @out)
    {
        Span<CpuidEntry> e = Entries;
        int i = 0;
        for (; i < (int)Nr; i++)
        {
            if (e[i].Function == @in.Eax && e[i].Index == @in.Ecx)
            {
                break;
            }
        }
        if (i == KvmConst.KVM_NR_CPUID_ENTRIES)
        {
            throw new InvalidOperationException("exceeded KVM_NR_CPUID_ENTRIES");
        }
        e[i].Eax = @out.Eax;
        e[i].Ebx = @out.Ebx;
        e[i].Ecx = @out.Ecx;
        e[i].Edx = @out.Edx;
        if (i == (int)Nr)
        {
            // Go leaves function and index unset for a new entry.
            Nr++;
        }
    }
}

/// <summary>Pending vCPU events (kvmVcpuEvents, kvm_vcpu_events).</summary>
[StructLayout(LayoutKind.Explicit, Size = 64)]
public struct VcpuEvents
{
    [FieldOffset(0)] public byte ExceptionInjected;
    [FieldOffset(1)] public byte ExceptionNr;
    [FieldOffset(2)] public byte ExceptionHasErrorCode;
    [FieldOffset(3)] public byte ExceptionPending;
    [FieldOffset(4)] public uint ExceptionErrorCode;
    [FieldOffset(8)] public byte InterruptInjected;
    [FieldOffset(9)] public byte InterruptNr;
    [FieldOffset(10)] public byte InterruptSoft;
    [FieldOffset(11)] public byte InterruptShadow;
    [FieldOffset(12)] public byte NmiInjected;
    [FieldOffset(13)] public byte NmiPending;
    [FieldOffset(14)] public byte NmiMasked;
    [FieldOffset(16)] public uint SipiVector;
    [FieldOffset(20)] public uint Flags;
    [FieldOffset(24)] public byte SmiSmm;
    [FieldOffset(25)] public byte SmiPending;
    [FieldOffset(26)] public byte SmiInsideNmi;
    [FieldOffset(27)] public byte SmiLatchedInit;
    [FieldOffset(28)] public byte TripleFaultPending;
    [FieldOffset(55)] public byte ExceptionHasPayload;
    [FieldOffset(56)] public ulong ExceptionPayload;
}

/// <summary>A device attribute (kvm_device_attr) as setTSCOffset passes it.</summary>
[StructLayout(LayoutKind.Explicit, Size = 24)]
public struct DeviceAttr
{
    [FieldOffset(0)] public uint Flags;
    [FieldOffset(4)] public uint Group;
    [FieldOffset(8)] public ulong Attr;
    [FieldOffset(16)] public ulong Addr;
}

/// <summary>The signal mask argument of KVM_SET_SIGNAL_MASK (setSignalMask).</summary>
[StructLayout(LayoutKind.Explicit, Size = 16)]
public struct SignalMaskArg
{
    [FieldOffset(0)] public uint Length;
    [FieldOffset(4)] public uint Mask1;
    [FieldOffset(8)] public uint Mask2;
}

/// <summary>An ioeventfd registration (kvmIoeventfd, kvm_ioeventfd).</summary>
[StructLayout(LayoutKind.Explicit, Size = 64)]
public struct KvmIoeventfd
{
    [FieldOffset(0)] public ulong DataMatch;
    [FieldOffset(8)] public ulong Addr;
    [FieldOffset(16)] public uint Len;
    [FieldOffset(20)] public int FD;
    [FieldOffset(24)] public uint Flags;
}

/// <summary>
/// A view of the shared kvm_run page (runData). Go casts the mapping to a
/// struct; the port reads and writes the fields at their offsets.
/// </summary>
public readonly struct RunData(nint addr)
{
    /// <summary>The address of the mapping.</summary>
    public nint Address => addr;

    private Span<byte> Bytes => Gvx.Interop.HostMemory.Span(addr, 32 + (32 * 8));

    public byte RequestInterruptWindow
    {
        get => Bytes[0];
        set => Bytes[0] = value;
    }

    public uint ExitReason
    {
        get => MemoryMarshal.Read<uint>(Bytes[8..]);
        set => MemoryMarshal.Write(Bytes[8..], in value);
    }

    public byte ReadyForInterruptInjection
    {
        get => Bytes[12];
        set => Bytes[12] = value;
    }

    public byte IfFlag
    {
        get => Bytes[13];
        set => Bytes[13] = value;
    }

    /// <summary>The union data of the exit, as 64-bit words.</summary>
    public ulong Data(int i) => MemoryMarshal.Read<ulong>(Bytes[(32 + (i * 8))..]);

    public void SetData(int i, ulong v) => MemoryMarshal.Write(Bytes[(32 + (i * 8))..], in v);
}

/// <summary>Byte views of the ioctl structures.</summary>
internal static class KvmBytes
{
    public static Span<byte> Of<T>(ref T v)
        where T : unmanaged => MemoryMarshal.AsBytes(new Span<T>(ref v));
}
