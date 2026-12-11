// The raw cycle counter of the host CPU (Go: sentrytime.Rdtsc, which reads
// the TSC on amd64 and CNTVCT_EL0 on arm64). The Windows systrap stub polls
// the same counter, so the Sentry must convert its spin windows into the same
// ticks. On Linux the guest vDSO reads the counter directly, so the Sentry's
// clock calibration must use it too. .NET exposes neither instruction, so the
// reader is a tiny machine code thunk in an executable page.
//
// Why unsafe: the thunk is called through an unmanaged function pointer.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Gvx.Interop;

/// <summary>Reads the TSC on amd64 and CNTVCT_EL0 on arm64.</summary>
[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
public static unsafe partial class CycleCounter
{
    private static readonly nint s_thunk = Build();

    /// <summary>Whether the reader is available.</summary>
    public static bool Available => s_thunk != 0;

    /// <summary>Reads the counter; 0 when the reader is unavailable.</summary>
    public static ulong Read() => s_thunk == 0 ? 0 : ((delegate* unmanaged<ulong>)s_thunk)();

    /// <summary>
    /// The frequency of the counter in Hz from CNTFRQ_EL0 on Linux arm64 (Go
    /// sentrytime.CNTFRQ); 0 elsewhere, where the frequency is not
    /// architectural.
    /// </summary>
    public static ulong Frequency() =>
        s_thunk == 0 || !OperatingSystem.IsLinux() || RuntimeInformation.ProcessArchitecture != Architecture.Arm64
            ? 0
            : ((delegate* unmanaged<ulong>)(s_thunk + LinuxArm64FrequencyOffset))();

    // Linux arm64: Go's Rdtsc (isb; mrs x0, cntvct_el0; ret) and getCNTFRQ
    // (mrs x0, cntfrq_el0; ret) at LinuxArm64FrequencyOffset.
    private const int LinuxArm64FrequencyOffset = 16;

    private static ReadOnlySpan<uint> LinuxArm64Code => [0xd5033fdf, 0xd53be040, 0xd65f03c0, 0xd503201f, 0xd53be000, 0xd65f03c0];

    private static nint Build()
    {
        if (OperatingSystem.IsLinux())
        {
            return BuildLinux();
        }
        ReadOnlySpan<byte> code = RuntimeInformation.ProcessArchitecture switch
        {
            // rdtsc; shl rdx, 32; or rax, rdx; ret
            Architecture.X64 => [0x0F, 0x31, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x09, 0xD0, 0xC3],
            // mrs x0, cntvct_el0; ret
            Architecture.Arm64 => [0x40, 0xE0, 0x3B, 0xD5, 0xC0, 0x03, 0x5F, 0xD6],
            _ => [],
        };
        if (code.IsEmpty)
        {
            return 0;
        }
        nint page = VirtualAlloc(0, 4096, 0x3000, 0x04); // MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE
        if (page == 0)
        {
            return 0;
        }
        code.CopyTo(new Span<byte>((void*)page, code.Length));
        uint old;
        if (VirtualProtect(page, 4096, 0x20, &old) == 0) // PAGE_EXECUTE_READ
        {
            return 0;
        }
        FlushInstructionCache(GetCurrentProcess(), page, 4096);
        return page;
    }

    // Go's Rdtsc: lfence; rdtsc; shl rdx, 32; or rax, rdx; ret on amd64, and
    // isb; mrs x0, cntvct_el0; ret on arm64. The page is made executable
    // before the seccomp filters forbid new executable mappings, because the
    // clocks read the counter at startup. On arm64 the kernel cleans the data
    // cache and invalidates the instruction cache when the mapping becomes
    // executable.
    private static nint BuildLinux()
    {
        ReadOnlySpan<byte> code = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X64 => [0x0F, 0xAE, 0xE8, 0x0F, 0x31, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x09, 0xD0, 0xC3],
            Architecture.Arm64 => MemoryMarshal.AsBytes(LinuxArm64Code),
            _ => [],
        };
        if (code.IsEmpty)
        {
            return 0;
        }
        const int protRead = 1, protWrite = 2, protExec = 4, mapPrivate = 2, mapAnonymous = 0x20;
        long page = Posix.Mmap(0, 4096, protRead | protWrite, mapPrivate | mapAnonymous, -1, 0);
        if (page < 0)
        {
            return 0;
        }
        code.CopyTo(new Span<byte>((void*)page, code.Length));
        if (Posix.Mprotect((nint)page, 4096, protRead | protExec) < 0)
        {
            return 0;
        }
        return (nint)page;
    }

    [LibraryImport("kernel32")]
    private static partial nint VirtualAlloc(nint addr, nuint size, uint type, uint protect);

    [LibraryImport("kernel32")]
    private static partial int VirtualProtect(nint addr, nuint size, uint protect, uint* old);

    [LibraryImport("kernel32")]
    private static partial int FlushInstructionCache(nint proc, nint addr, nuint size);

    [LibraryImport("kernel32")]
    private static partial nint GetCurrentProcess();
}
