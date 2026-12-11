// Port of the small pure files of pkg/sentry/platform/systrap:
// fault_access_xplat.go, sysmsg_budget_xplat.go, sysmsg_limit_xplat.go,
// sysmsg_limit_android_xplat.go, and stubimage_xplat.go.

using System.Buffers.Binary;
using Gvx.Abi;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>
/// Finds the access of a fault when the host kernel reports none (Go:
/// faultAccessInferrer). An instruction fetch has the fault address equal
/// to the instruction pointer; any other fault is a read first, and the
/// second fault in a row at the same instruction and address is a write.
/// </summary>
public struct FaultAccessInferrer
{
    /// <summary>The si_code of a fault on an unmapped page.</summary>
    public const int SegvMaperr = 1;

    /// <summary>The si_code of a fault on a mapped page with the wrong permission.</summary>
    public const int SegvAccerr = 2;

    private bool _pending;
    private ulong _ip;
    private ulong _addr;

    /// <summary>Whether the last fault was inferred as a read and no syscall ran after it.</summary>
    public readonly bool Pending => _pending;

    /// <summary>
    /// Returns the access of a SIGSEGV (Go: infer). sigError is the raw
    /// amd64 error code or arm64 ESR value of the frame; infer clears it.
    /// </summary>
    public AccessType Infer(AccessType reported, ref ulong sigError, ulong ip, in SignalInfo info)
    {
        ulong raw = sigError;
        sigError = 0;
        if (raw != 0 || (info.Code != SegvMaperr && info.Code != SegvAccerr))
        {
            _pending = false;
            return reported;
        }
        ulong addr = info.Addr();
        if (ip == addr)
        {
            _pending = false;
            return AccessType.ExecuteOnly;
        }
        if (_pending && _ip == ip && _addr == addr)
        {
            _pending = false;
            return AccessType.WriteOnly;
        }
        _pending = true;
        _ip = ip;
        _addr = addr;
        return AccessType.ReadOnly;
    }

    /// <summary>Forgets the pending read (Go: reset).</summary>
    public void Reset() => _pending = false;
}

/// <summary>The sysmsg thread budget of a stub (Go: sysmsg_budget_xplat.go and sysmsg_limit_*.go).</summary>
public static class SysmsgBudget
{
    /// <summary>The sysmsg threads of one stub on Android (Go: androidMaxSysmsgThreads).</summary>
    public const int AndroidMaxSysmsgThreads = 2;

    /// <summary>
    /// Reports whether a stub may spawn another sysmsg thread within the
    /// limit, counting stack slots left out of use (Go: canCreateSysmsgThread).
    /// </summary>
    public static bool CanCreateSysmsgThread(long active, long outOfUse, long nrThreads, long limit) =>
        active + outOfUse < limit && active < nrThreads;

    /// <summary>
    /// The largest number of sysmsg threads of one stub for procs base
    /// GOMAXPROCS (Go: sysmsgThreadLimit). Android caps it; Linux keeps procs.
    /// </summary>
    public static long SysmsgThreadLimit(long procs) =>
        OperatingSystem.IsAndroid() ? Math.Min(procs, AndroidMaxSysmsgThreads) : procs;

    /// <summary>The Linux value of <see cref="SysmsgThreadLimit"/>.</summary>
    public static long SysmsgThreadLimitLinux(long procs) => procs;

    /// <summary>The Android value of <see cref="SysmsgThreadLimit"/>.</summary>
    public static long SysmsgThreadLimitAndroid(long procs) => Math.Min(procs, AndroidMaxSysmsgThreads);
}

/// <summary>The executable that Windows maps into a stub process (Go: stubimage_xplat.go).</summary>
public static class StubImage
{
    public const ushort PEMachineAMD64 = 0x8664;
    public const ushort PEMachineARM64 = 0xAA64;

    /// <summary>The size of the file in bytes.</summary>
    public const int Size = 0x400;

    private const uint FileAlign = 0x200;
    private const uint SectionAlign = 0x1000;
    private const ulong ImageBase = 0x140000000;
    private const int RelocOff = 0x20;
    private const int LoadOff = 0x40;
    private const uint LoadSize = 0x140;
    private const int LoadConfigGuardFlagsOff = 0x90;
    private const uint GuardSecurityCookieUnused = 0x800;

    /// <summary>Returns the bytes of a console executable for machine (Go: buildStubImage).</summary>
    public static byte[] Build(ushort machine)
    {
        var img = new byte[Size];
        img[0] = (byte)'M';
        img[1] = (byte)'Z';
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(0x3C), 0x40);

        Span<byte> nt = img.AsSpan(0x40);
        "PE\0\0"u8.CopyTo(nt);
        BinaryPrimitives.WriteUInt16LittleEndian(nt[4..], machine);
        BinaryPrimitives.WriteUInt16LittleEndian(nt[6..], 1); // sections
        BinaryPrimitives.WriteUInt16LittleEndian(nt[20..], 0xF0); // size of the optional header
        BinaryPrimitives.WriteUInt16LittleEndian(nt[22..], 0x22); // executable, large address aware

        Span<byte> opt = nt[24..];
        BinaryPrimitives.WriteUInt16LittleEndian(opt, 0x20B); // PE32+
        BinaryPrimitives.WriteUInt32LittleEndian(opt[4..], FileAlign);
        BinaryPrimitives.WriteUInt32LittleEndian(opt[16..], SectionAlign); // entry point
        BinaryPrimitives.WriteUInt32LittleEndian(opt[20..], SectionAlign); // base of code
        BinaryPrimitives.WriteUInt64LittleEndian(opt[24..], ImageBase);
        BinaryPrimitives.WriteUInt32LittleEndian(opt[32..], SectionAlign);
        BinaryPrimitives.WriteUInt32LittleEndian(opt[36..], FileAlign);
        BinaryPrimitives.WriteUInt16LittleEndian(opt[40..], 10); // operating system version
        BinaryPrimitives.WriteUInt16LittleEndian(opt[48..], 10); // subsystem version
        BinaryPrimitives.WriteUInt32LittleEndian(opt[56..], 2 * SectionAlign);
        BinaryPrimitives.WriteUInt32LittleEndian(opt[60..], FileAlign);
        BinaryPrimitives.WriteUInt16LittleEndian(opt[68..], 3); // console subsystem
        // High entropy, dynamic base, no execute, and terminal server aware.
        BinaryPrimitives.WriteUInt16LittleEndian(opt[70..], 0x8160);
        BinaryPrimitives.WriteUInt64LittleEndian(opt[72..], 0x100000);
        BinaryPrimitives.WriteUInt64LittleEndian(opt[80..], 0x1000);
        BinaryPrimitives.WriteUInt64LittleEndian(opt[88..], 0x100000);
        BinaryPrimitives.WriteUInt64LittleEndian(opt[96..], 0x1000);
        BinaryPrimitives.WriteUInt32LittleEndian(opt[108..], 16);
        // Directory 5 is the base relocation table, and 10 the load configuration.
        BinaryPrimitives.WriteUInt32LittleEndian(opt[(112 + (5 * 8))..], SectionAlign + RelocOff);
        BinaryPrimitives.WriteUInt32LittleEndian(opt[(112 + (5 * 8) + 4)..], 8);
        BinaryPrimitives.WriteUInt32LittleEndian(opt[(112 + (10 * 8))..], SectionAlign + LoadOff);
        BinaryPrimitives.WriteUInt32LittleEndian(opt[(112 + (10 * 8) + 4)..], LoadSize);

        Span<byte> sec = nt[(24 + 0xF0)..];
        ".text"u8.CopyTo(sec);
        BinaryPrimitives.WriteUInt32LittleEndian(sec[8..], FileAlign);
        BinaryPrimitives.WriteUInt32LittleEndian(sec[12..], SectionAlign);
        BinaryPrimitives.WriteUInt32LittleEndian(sec[16..], FileAlign);
        BinaryPrimitives.WriteUInt32LittleEndian(sec[20..], FileAlign);
        BinaryPrimitives.WriteUInt32LittleEndian(sec[36..], 0x60000020); // code, execute, read

        Span<byte> text = img.AsSpan((int)FileAlign);
        if (machine == PEMachineARM64)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(text, 0x52800000); // mov w0, #0
            BinaryPrimitives.WriteUInt32LittleEndian(text[4..], 0xD65F03C0); // ret
        }
        else
        {
            text[0] = 0x31; // xor eax, eax
            text[1] = 0xC0;
            text[2] = 0xC3; // ret
        }
        BinaryPrimitives.WriteUInt32LittleEndian(text[RelocOff..], SectionAlign); // page of the empty block
        BinaryPrimitives.WriteUInt32LittleEndian(text[(RelocOff + 4)..], 8); // size of the block
        BinaryPrimitives.WriteUInt32LittleEndian(text[LoadOff..], LoadSize);
        BinaryPrimitives.WriteUInt32LittleEndian(text[(LoadOff + LoadConfigGuardFlagsOff)..], GuardSecurityCookieUnused);
        return img;
    }
}
