// The pure parts of pkg/sentry/platform/systrap/arch_windows_amd64.go and
// arch_windows_arm64.go: the engine pages, the trampoline and guarded-site
// slot layout, the FS repair checks, the island checks, and the dispatch to
// the host architecture. Go builds one architecture; the port carries both
// and picks the host's.

using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Sentry.Arch;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using Arm64Context = Gvx.Sentry.Arch.Arm64.Context64;
using HvcommonPkg = Gvx.Sentry.Platform.Hvcommon.Hvcommon;
using PtraceRegs = Gvx.Abi.Amd64.PtraceRegs;

namespace Gvx.Sentry.Platform.Systrap.Windows;

/// <summary>The architecture parts of the Windows engine (Go: arch_windows_amd64.go and arch_windows_arm64.go).</summary>
public static class WinArch
{
    private static readonly bool s_arm64 = RuntimeInformation.ProcessArchitecture == Architecture.Arm64;

    // ---- amd64 ----

    /// <summary>The trampoline slots of one stub (Go: maxSlots).</summary>
    public const int MaxSlots = 512;

    /// <summary>The size of one FS base trampoline (Go: trampStride).</summary>
    public const int TrampStride = 32;

    /// <summary>The FS repairs at one pc without progress before a signal (Go: fsRepairLimit).</summary>
    public const int FsRepairLimit = 8;

    /// <summary>The data slots of the trampolines in the engine pages (Go: slotBase, slotStride).</summary>
    public const int SlotBase = (int)WinLayout.CodeSize;
    public const int SlotStride = 16;

    /// <summary>The guarded-site scratch code slots (Go: guardCodeBase, guardCodeStride).</summary>
    public const int GuardCodeBase = WinLayout.GuardCodeOffset;
    public const int GuardCodeStride = 28;

    /// <summary>The guarded-site data slots (Go: guardDataBase, guardDataStride).</summary>
    public const int GuardDataBase = SlotBase + (MaxSlots * SlotStride);
    public const int GuardDataStride = 16;

    /// <summary>The bytes that one fetch can span on amd64 (Go: fetchWindow).</summary>
    public const ulong FetchWindowAmd64 = X86Decode.Amd64MaxInsnLen;

    /// <summary>The bytes that one fetch can span on arm64 (Go: fetchWindow).</summary>
    public const ulong FetchWindowArm64 = 4;

    /// <summary>The fetch window of the host (Go: fetchWindow).</summary>
    public static ulong FetchWindow => s_arm64 ? FetchWindowArm64 : FetchWindowAmd64;

    /// <summary>The offset of the tail of a syscall slot on the host (Go: winSlotTailOffset).</summary>
    public static ulong SlotTailOffset => s_arm64 ? WinLayoutArm64.SlotTailOffset : (ulong)StubCodeAmd64.SlotTailOffset;

    /// <summary>The reach of an FS base repair around zero (Go: fsBaseReach).</summary>
    public const ulong FsBaseReach = 1 << 24;

    /// <summary>The address of the FS trampoline of slot (Go: trampAddr).</summary>
    public static ulong TrampAddr(int slot) => WinStubLayout.InternalBase + ((ulong)slot * TrampStride);

    /// <summary>The address of the guarded-site code slot (Go: guardCodeAddr).</summary>
    public static ulong GuardCodeAddr(int slot) => WinStubLayout.InternalBase + GuardCodeBase + ((ulong)slot * GuardCodeStride);

    /// <summary>Whether pc lies in the guarded-site code slots (Go: inGuardCode).</summary>
    public static bool InGuardCode(ulong pc) =>
        pc >= WinStubLayout.InternalBase + GuardCodeBase && pc < WinStubLayout.InternalBase + GuardCodeBase + (MaxSlots * GuardCodeStride);

    /// <summary>Writes the amd64 FS base trampolines into the code page (Go: writeInternalCode).</summary>
    public static void WriteInternalCodeAmd64(Span<byte> page)
    {
        page.Fill(0xCC);
        for (int i = 0; i < MaxSlots; i++)
        {
            int off = i * TrampStride;
            Span<byte> code = page.Slice(off, TrampStride);
            ReadOnlySpan<byte> wrfsbase = [0xF3, 0x48, 0x0F, 0xAE, 0xD0];
            wrfsbase.CopyTo(code);
            code[5] = 0x48;
            code[6] = 0x8B;
            code[7] = 0x05;
            BinaryPrimitives.WriteUInt32LittleEndian(code[8..], (uint)(SlotBase + (SlotStride * i) - (off + 12)));
            code[12] = 0xFF;
            code[13] = 0x25;
            BinaryPrimitives.WriteUInt32LittleEndian(code[14..], (uint)(SlotBase + (SlotStride * i) + 8 - (off + 18)));
            code[18..].Fill(0xCC);
        }
    }

    // ---- arm64 ----

    public const uint Arm64BRK = 0xd4200000;
    public const uint BrkSyscall = 0x5c0;
    public const uint BrkCTR = 0x5c1;
    public const uint BrkSetTLS = 0x5c3;
    public const uint BrkMSRTLS = 0x5c4;
    public const uint BrkMRSTLS = 0x5c6;
    public const uint Arm64ICIVAU = 0xd50b7520;

    /// <summary>A BRK with imm (Go: brkWord).</summary>
    public static uint BrkWord(uint imm) => HvcommonPkg.BRK((ushort)imm);

    /// <summary>Writes the arm64 TLS routine into the code page (Go: writeInternalCode).</summary>
    public static void WriteInternalCodeArm64(Span<byte> page)
    {
        for (int i = 0; i + 4 <= page.Length; i += 4)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(page[i..], BrkWord(0xfff));
        }
        BinaryPrimitives.WriteUInt32LittleEndian(page, 0xd51bd050); // msr tpidr_el0, x16
        BinaryPrimitives.WriteUInt32LittleEndian(page[4..], BrkWord(BrkSetTLS));
    }

    // ---- dispatch ----

    /// <summary>Writes the engine code of the host architecture (Go: writeInternalCode).</summary>
    public static void WriteInternalCode(Span<byte> page)
    {
        if (s_arm64)
        {
            WriteInternalCodeArm64(page);
        }
        else
        {
            WriteInternalCodeAmd64(page);
        }
    }

    /// <summary>Whether addr lies near address zero or near the top of the space (Go: nearZeroBase).</summary>
    public static bool NearZeroBase(ulong addr, ulong guestMin) =>
        addr < Math.Min(FsBaseReach, guestMin) || addr > ulong.MaxValue - FsBaseReach;

    /// <summary>Whether the prefixes of code hold an FS override (Go: hasFSPrefix).</summary>
    public static bool HasFSPrefix(ReadOnlySpan<byte> code)
    {
        foreach (byte b in code)
        {
            if (b == 0x64)
            {
                return true;
            }
            if (!X86Decode.IsX86Prefix(b))
            {
                return false;
            }
        }
        return false;
    }

    /// <summary>Sets general register reg in hardware order (Go: putArchGPR).</summary>
    public static void PutArchGPR(ref PtraceRegs r, byte reg, ulong val)
    {
        switch (reg)
        {
            case 0: r.Rax = val; break;
            case 1: r.Rcx = val; break;
            case 2: r.Rdx = val; break;
            case 3: r.Rbx = val; break;
            case 4: r.Rsp = val; break;
            case 5: r.Rbp = val; break;
            case 6: r.Rsi = val; break;
            case 7: r.Rdi = val; break;
            case 8: r.R8 = val; break;
            case 9: r.R9 = val; break;
            case 10: r.R10 = val; break;
            case 11: r.R11 = val; break;
            case 12: r.R12 = val; break;
            case 13: r.R13 = val; break;
            case 14: r.R14 = val; break;
            case 15: r.R15 = val; break;
        }
    }

    /// <summary>Fills an island with INT3 on amd64; arm64 islands keep zeros (Go: initIslandBytes).</summary>
    public static void InitIslandBytes(Span<byte> b) => InitIslandBytes(b, s_arm64);

    /// <summary>initIslandBytes for the given architecture.</summary>
    public static void InitIslandBytes(Span<byte> b, bool arm64)
    {
        if (!arm64)
        {
            InitIslandBytesAmd64(b);
        }
    }

    /// <summary>The amd64 island fill (Go: initIslandBytes on amd64).</summary>
    public static void InitIslandBytesAmd64(Span<byte> b) => b.Fill(PatcherAmd64.INT3);

    /// <summary>Whether an island base is safe for a site (Go: islandBaseSafe).</summary>
    public static bool IslandBaseSafe(ulong site, ulong islandBase) => IslandBaseSafe(site, islandBase, s_arm64);

    /// <summary>islandBaseSafe for the given architecture; arm64 accepts every base.</summary>
    public static bool IslandBaseSafe(ulong site, ulong islandBase, bool arm64) => arm64 || PatcherAmd64.IslandBaseSafe(site, islandBase);

    /// <summary>Whether an island base is safe for a code page (Go: islandBaseSafeForPage).</summary>
    public static bool IslandBaseSafeForPage(ulong codePage, ulong islandBase) => IslandBaseSafeForPage(codePage, islandBase, s_arm64);

    /// <summary>islandBaseSafeForPage for the given architecture.</summary>
    public static bool IslandBaseSafeForPage(ulong codePage, ulong islandBase, bool arm64) => arm64 || PatcherAmd64.IslandBaseSafeForPage(codePage, islandBase);

    /// <summary>Whether the bytes around a slot form no raw kernel opcode (Go: slotSeamSafe).</summary>
    public static bool SlotSeamSafe(ReadOnlySpan<byte> page, uint off, uint size) => SlotSeamSafe(page, off, size, s_arm64);

    /// <summary>slotSeamSafe for the given architecture.</summary>
    public static bool SlotSeamSafe(ReadOnlySpan<byte> page, uint off, uint size, bool arm64) => arm64 || SlotSeamSafeAmd64(page, off, size);

    /// <summary>The amd64 check of slotSeamSafe.</summary>
    public static bool SlotSeamSafeAmd64(ReadOnlySpan<byte> page, uint off, uint size)
    {
        int lo = (int)off;
        if (lo > 0)
        {
            lo--;
        }
        int hi = Math.Min(page.Length, (int)(off + size) + 1);
        return !PatcherAmd64.HasRawKernelExit(page[lo..hi]);
    }

    /// <summary>Whether b holds an opcode byte that can join a neighbor page into a site (Go: edgeHasPatchByte).</summary>
    public static bool EdgeHasPatchByte(ReadOnlySpan<byte> b)
    {
        foreach (byte v in b)
        {
            if (v is 0x05 or 0x0F or 0xAE or 0x65 or 0xCD or 0x2E or 0x34)
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Whether the edges of page hold no patchable opcode bytes (Go: cleanBoundarySafe).</summary>
    public static bool CleanBoundarySafe(ReadOnlySpan<byte> page) =>
        page.Length >= 2 * 15 && !EdgeHasPatchByte(page[..15]) && !EdgeHasPatchByte(page[^15..]);

    /// <summary>The program counter of ac (Go: archPC).</summary>
    public static ulong ArchPC(IArchContext ac) => ac is Arm64Context a ? a.StateData().Regs.Pc : ((Amd64Context)ac).StateData().Regs.Rip;

    /// <summary>The system call number of a probe stop (Go: probeSyscallNumber).</summary>
    public static ulong ProbeSyscallNumber(IArchContext ac) =>
        ac is Arm64Context a ? a.StateData().Regs.Regs[8] : ((Amd64Context)ac).StateData().Regs.Orig_rax;

    /// <summary>The probe program of the host architecture (Go: probeProgram).</summary>
    public static byte[] ProbeProgram(int calls) => s_arm64 ? StubCodeArm64.ProbeProgram(calls) : StubCodeAmd64.ProbeProgram(calls);

    /// <summary>The SYSCALL site counters of the amd64 engine (Go: siteStats).</summary>
    public static long SitesPost;
    public static long SitesPre;
    public static long SitesNoSlot;
    public static readonly long[] SitesTrap = new long[16];

    /// <summary>The site statistics of the host (Go: archStatsLine).</summary>
    public static string StatsLine()
    {
        if (s_arm64)
        {
            return "";
        }
        var b = new StringBuilder();
        b.Append(CultureInfo.InvariantCulture, $"SYSCALL sites: jmp behind {SitesPost}, jmp before {SitesPre}, trap for no slot {SitesNoSlot}; trap for");
        foreach (PlanReject r in Enum.GetValues<PlanReject>())
        {
            if ((int)r > 0 && (int)r < SitesTrap.Length)
            {
                b.Append(CultureInfo.InvariantCulture, $" {StubCodeAmd64.Name(r)} {SitesTrap[(int)r]},");
            }
        }
        return b.ToString().TrimEnd(',');
    }
}
