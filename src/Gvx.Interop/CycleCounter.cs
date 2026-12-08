// The raw cycle counter of the host CPU (Go: sentrytime.Rdtsc on amd64 and
// the CNTVCT_EL0 read of the arm64 stub). The Windows systrap stub polls the
// same counter, so the Sentry must convert its spin windows into the same
// ticks. .NET exposes neither instruction, so the reader is a tiny machine
// code thunk in an executable page.
//
// Why unsafe: the thunk is called through an unmanaged function pointer.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Gvx.Interop;

/// <summary>Reads the TSC on amd64 and CNTVCT_EL0 on arm64 (Windows only).</summary>
[SupportedOSPlatform("windows")]
public static unsafe partial class CycleCounter
{
    private static readonly nint s_thunk = Build();

    /// <summary>Whether the reader is available.</summary>
    public static bool Available => s_thunk != 0;

    /// <summary>Reads the counter; 0 when the reader is unavailable.</summary>
    public static ulong Read() => s_thunk == 0 ? 0 : ((delegate* unmanaged<ulong>)s_thunk)();

    private static nint Build()
    {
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

    [LibraryImport("kernel32")]
    private static partial nint VirtualAlloc(nint addr, nuint size, uint type, uint protect);

    [LibraryImport("kernel32")]
    private static partial int VirtualProtect(nint addr, nuint size, uint protect, uint* old);

    [LibraryImport("kernel32")]
    private static partial int FlushInstructionCache(nint proc, nint addr, nuint size);

    [LibraryImport("kernel32")]
    private static partial nint GetCurrentProcess();
}
