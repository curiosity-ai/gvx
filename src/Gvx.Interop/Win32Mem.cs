// Windows virtual memory calls for the pgalloc memory file backing (Go:
// pkg/sentry/pgalloc/memory_file_windows.go, through golang.org/x/sys/windows):
// VirtualAlloc, VirtualFree, VirtualLock, VirtualUnlock, and
// DiscardVirtualMemory in this process.
//
// Every call returns 0 on success or the Win32 error code.
//
// Why unsafe: none of these calls take pointers to managed memory, but they
// act on raw addresses of host mappings, so they live with the other host calls.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Gvx.Interop;

/// <summary>Virtual memory calls of kernel32 in the current process.</summary>
[SupportedOSPlatform("windows")]
public static partial class Win32Mem
{
    private const string Kernel32 = "kernel32";

    /// <summary>MEM_COMMIT.</summary>
    public const uint MemCommit = 0x1000;

    /// <summary>MEM_RESERVE.</summary>
    public const uint MemReserve = 0x2000;

    /// <summary>MEM_DECOMMIT.</summary>
    public const uint MemDecommit = 0x4000;

    /// <summary>MEM_RELEASE.</summary>
    public const uint MemRelease = 0x8000;

    /// <summary>MEM_RESET.</summary>
    public const uint MemReset = 0x80000;

    /// <summary>PAGE_READWRITE.</summary>
    public const uint PageReadwrite = 0x04;

    /// <summary>SEC_RESERVE.</summary>
    public const uint SecReserve = 0x04000000;

    /// <summary>FILE_MAP_WRITE.</summary>
    public const uint FileMapWrite = 0x2;

    /// <summary>FILE_MAP_READ.</summary>
    public const uint FileMapRead = 0x4;

    /// <summary>ERROR_INVALID_PARAMETER.</summary>
    public const int ErrorInvalidParameter = 87;

    private static int Err(bool ok) => ok ? 0 : Marshal.GetLastPInvokeError();

    /// <summary>VirtualAlloc. Returns 0 or the Win32 error; got is the base address.</summary>
    public static int VirtualAlloc(nint addr, nuint size, uint type, uint protect, out nint got)
    {
        got = VirtualAllocNative(addr, size, type, protect);
        return got == 0 ? Marshal.GetLastPInvokeError() : 0;
    }

    /// <summary>VirtualFree.</summary>
    public static int VirtualFree(nint addr, nuint size, uint type) => Err(VirtualFreeNative(addr, size, type) != 0);

    /// <summary>VirtualLock.</summary>
    public static int VirtualLock(nint addr, nuint size) => Err(VirtualLockNative(addr, size) != 0);

    /// <summary>VirtualUnlock.</summary>
    public static int VirtualUnlock(nint addr, nuint size) => Err(VirtualUnlockNative(addr, size) != 0);

    /// <summary>DiscardVirtualMemory. It returns a Win32 error code itself, not a BOOL.</summary>
    public static int DiscardVirtualMemory(nint addr, nuint size) => (int)DiscardVirtualMemoryNative(addr, size);

    [LibraryImport(Kernel32, EntryPoint = "VirtualAlloc", SetLastError = true)]
    private static partial nint VirtualAllocNative(nint addr, nuint size, uint type, uint protect);

    [LibraryImport(Kernel32, EntryPoint = "VirtualFree", SetLastError = true)]
    private static partial int VirtualFreeNative(nint addr, nuint size, uint type);

    [LibraryImport(Kernel32, EntryPoint = "VirtualLock", SetLastError = true)]
    private static partial int VirtualLockNative(nint addr, nuint size);

    [LibraryImport(Kernel32, EntryPoint = "VirtualUnlock", SetLastError = true)]
    private static partial int VirtualUnlockNative(nint addr, nuint size);

    [LibraryImport(Kernel32, EntryPoint = "DiscardVirtualMemory")]
    private static partial uint DiscardVirtualMemoryNative(nint addr, nuint size);
}
