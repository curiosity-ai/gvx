// Port of pkg/sentry/platform/slimvm/slimvm_const.go,
// slimvm_const_amd64.go, physical_map_amd64.go, and the structures of
// slimvm_amd64.go and machine.go: the /dev/slimvm ioctl numbers, exit
// statuses, and the vCPU configuration block the module reads and writes.
// The register structures share the kvm_regs and kvm_sregs layout of the
// KVM engine, so the port reuses Gvx.Sentry.Platform.Kvm's types.

using System.Runtime.InteropServices;
using Gvx.Sentry.Platform.Kvm;

namespace Gvx.Sentry.Platform.Slimvm;

/// <summary>Constants of the SlimVM kernel module.</summary>
public static class SlimvmConst
{
    public const long SLIMVM_EXIT_EXCEPTION = 0x1;
    public const long SLIMVM_EXIT_IO = 0x2;
    public const long SLIMVM_EXIT_HYPERCALL = 0x3;
    public const long SLIMVM_EXIT_DEBUG = 0x4;
    public const long SLIMVM_EXIT_HLT = 0x5;
    public const long SLIMVM_EXIT_MMIO = 0x6;
    public const long SLIMVM_EXIT_IRQ_WINDOW_OPEN = 0x7;
    public const long SLIMVM_EXIT_SHUTDOWN = 0x8;
    public const long SLIMVM_EXIT_FAIL_ENTRY = 0x9;
    public const long SLIMVM_EXIT_INTR = 0xa;
    public const long SLIMVM_EXIT_INTERNAL_ERROR = 0x11;
    public const long SLIMVM_EXIT_MSR_WRITE = 0x20;

    public const int SLIMVM_NR_VCPUS = 0x800;
    public const int SLIMVM_NR_INTERRUPTS = 0x100;
    public const int SLIMVM_NR_CPUID_ENTRIES = 0x100;

    public const ulong SLIMVM_RUN = 0x81f8e901;
    public const ulong SLIMVM_SET_TSS_ADDR = 0xe907;
    public const ulong SLIMVM_CREATE_VCPU = 0xe908;
    public const ulong SLIMVM_NMI = 0xe90a;

    /// <summary>Physical memory reserved from address zero (reservedMemory).</summary>
    public const ulong ReservedMemory = 0x100000000;
}

/// <summary>A guest memory region the module maps (userMemoryRegion).</summary>
[StructLayout(LayoutKind.Explicit, Size = 24)]
public struct SlimvmMemoryRegion
{
    [FieldOffset(0)] public ulong UserspaceAddr;
    [FieldOffset(8)] public ulong GuestPhysAddr;
    [FieldOffset(16)] public ulong MemorySize;
}

/// <summary>The configuration block of a vCPU (slimvmConfig).</summary>
[StructLayout(LayoutKind.Explicit, Size = Size)]
public struct SlimvmConfig
{
    /// <summary>The structure size.</summary>
    public const int Size = 504;

    /// <summary>The offset of Vcpu, which the NMI ioctl points at.</summary>
    public const int VcpuOffset = 472;

    /// <summary>The offset of Status.</summary>
    public const int StatusOffset = 464;

    [FieldOffset(0)] public UserRegs UserRegs;
    [FieldOffset(144)] public SystemRegs SysRegs;
    [FieldOffset(456)] public long SandboxID;
    [FieldOffset(StatusOffset)] public long Status;
    [FieldOffset(VcpuOffset)] public ulong Vcpu;
    [FieldOffset(480)] public ulong PagefaultPhysical;
    [FieldOffset(488)] public ulong MemoryRegionNum;
    [FieldOffset(496)] public ulong MemoryRegionAddr;
}
