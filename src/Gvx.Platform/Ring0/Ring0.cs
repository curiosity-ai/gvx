// Port of the architecture-neutral parts of pkg/ring0: ring0.go, defs.go
// (CPU vendors), and bluepill_darwin.go / bluepill_windows.go (the shared
// communication page of the hypervisor stub).

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Threading;

namespace Gvx.Ring0;

/// <summary>Package values shared by both architectures.</summary>
public static class Ring0
{
    /// <summary>An Intel CPU.</summary>
    public const ulong CPUIntel = 0;

    /// <summary>An AMD (or compatible) CPU.</summary>
    public const ulong CPUAMD = 1;

    /// <summary>The host CPU vendor (CPUVendor).</summary>
    public static ulong CPUVendor;
}

/// <summary>Why the hypervisor stub returned to the Sentry (BluepillExitReason).</summary>
public enum BluepillExitReason : uint
{
    BluepillExitNone = 0,
    BluepillExitSyscall = 1,
    BluepillExitPageFault = 2,
    BluepillExitInterrupt = 3,
    BluepillExitException = 4,
}

/// <summary>
/// A view of the page shared between the hypervisor guest stub and the
/// Sentry thread (BluepillCommPage). It overlays a 4096-byte block, as Go
/// overlays the struct on the page.
/// </summary>
public readonly struct BluepillCommPage
{
    /// <summary>The size of the page (unsafe.Sizeof(BluepillCommPage{})).</summary>
    public const int Size = 4096;

    public const int RegsOffset = 0;
    public const int SPOffset = 248;
    public const int PCOffset = 256;
    public const int PstateOrRflagsOffset = 264;
    public const int TLSOffset = 272;
    public const int FaultAddrOffset = 280;
    public const int FaultCodeOffset = 288;
    public const int VectorOffset = 296;
    public const int ExitReasonOffset = 304;
    public const int PendingInterruptOffset = 308;
    public const int TLSUpdatedOffset = 312;

    private readonly Memory<byte> _page;

    private BluepillCommPage(Memory<byte> page) => _page = page;

    /// <summary>The underlying page.</summary>
    public Memory<byte> Page => _page;

    /// <summary>Views page as the communication page; false when it is too small (OverlayBluepillCommPage).</summary>
    public static bool TryOverlay(Memory<byte> page, out BluepillCommPage comm)
    {
        comm = default;
        if (page.Length < Size)
        {
            return false;
        }
        comm = new BluepillCommPage(page);
        return true;
    }

    private Span<byte> S => _page.Span;

    /// <summary>General register i (Regs[i]).</summary>
    public ulong Reg(int i) => BinaryPrimitives.ReadUInt64LittleEndian(S[(RegsOffset + (8 * i))..]);

    public void SetReg(int i, ulong v) => BinaryPrimitives.WriteUInt64LittleEndian(S[(RegsOffset + (8 * i))..], v);

    public ulong SP { get => U64(SPOffset); set => SetU64(SPOffset, value); }

    public ulong PC { get => U64(PCOffset); set => SetU64(PCOffset, value); }

    public ulong PstateOrRflags { get => U64(PstateOrRflagsOffset); set => SetU64(PstateOrRflagsOffset, value); }

    public ulong TLS { get => U64(TLSOffset); set => SetU64(TLSOffset, value); }

    public ulong FaultAddr { get => U64(FaultAddrOffset); set => SetU64(FaultAddrOffset, value); }

    public ulong FaultCode { get => U64(FaultCodeOffset); set => SetU64(FaultCodeOffset, value); }

    public ulong Vector { get => U64(VectorOffset); set => SetU64(VectorOffset, value); }

    public BluepillExitReason ExitReason
    {
        get => (BluepillExitReason)BinaryPrimitives.ReadUInt32LittleEndian(S[ExitReasonOffset..]);
        set => BinaryPrimitives.WriteUInt32LittleEndian(S[ExitReasonOffset..], (uint)value);
    }

    public uint TLSUpdated
    {
        get => BinaryPrimitives.ReadUInt32LittleEndian(S[TLSUpdatedOffset..]);
        set => BinaryPrimitives.WriteUInt32LittleEndian(S[TLSUpdatedOffset..], value);
    }

    private ref uint PendingInterrupt => ref MemoryMarshal.Cast<byte, uint>(S.Slice(PendingInterruptOffset, 4))[0];

    /// <summary>Asks the guest stub to exit at its next check (SetPendingInterrupt).</summary>
    public void SetPendingInterrupt() => Volatile.Write(ref PendingInterrupt, 1);

    /// <summary>Clears the pending interrupt and reports whether it was set (ConsumePendingInterrupt).</summary>
    public bool ConsumePendingInterrupt() => Interlocked.Exchange(ref PendingInterrupt, 0) != 0;

    private ulong U64(int off) => BinaryPrimitives.ReadUInt64LittleEndian(S[off..]);

    private void SetU64(int off, ulong v) => BinaryPrimitives.WriteUInt64LittleEndian(S[off..], v);
}
