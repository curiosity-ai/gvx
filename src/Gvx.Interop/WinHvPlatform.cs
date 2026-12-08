// Windows Hypervisor Platform calls (Go: backend_windows.go of
// pkg/sentry/platform/whpx). WinHvPlatform.dll loads from System32 on first
// use, as windows.NewLazySystemDLL does, so a host without the optional
// Windows feature still starts.
//
// Every WHv call returns its HRESULT. Load and Find return 0 or the Win32
// error code of LoadLibraryExW and GetProcAddress, so the caller can build
// Go's DLLError text.
//
// Why unsafe: the calls go through function pointers that GetProcAddress
// returns, with pointers to register, exit-context, and state buffers.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Gvx.Interop;

/// <summary>Thin wrappers over WinHvPlatform.dll and the kernel32 calls of the whpx backend.</summary>
[SupportedOSPlatform("windows")]
public static unsafe partial class WinHvPlatform
{
    /// <summary>The DLL name.</summary>
    public const string DllName = "WinHvPlatform.dll";

    private const string Kernel32 = "kernel32";
    private const uint LoadLibrarySearchSystem32 = 0x800;

    private static readonly Lock s_mu = new();
    private static nint s_dll;
    private static int s_loadErr = -1;
    private static readonly Dictionary<string, (nint Addr, int Err)> s_procs = new(StringComparer.Ordinal);

    /// <summary>Loads WinHvPlatform.dll from System32 once. Returns 0 or the Win32 error code.</summary>
    public static int Load()
    {
        lock (s_mu)
        {
            return LoadLocked();
        }
    }

    private static int LoadLocked()
    {
        if (s_loadErr == 0)
        {
            return 0;
        }
        nint h = LoadLibraryExW(DllName, 0, LoadLibrarySearchSystem32);
        if (h == 0)
        {
            return Marshal.GetLastPInvokeError();
        }
        s_dll = h;
        s_loadErr = 0;
        return 0;
    }

    /// <summary>
    /// Resolves an export of WinHvPlatform.dll, loading the DLL first.
    /// Returns 0, or the Win32 error and whether the load (true) or the lookup
    /// (false) failed.
    /// </summary>
    public static int Find(string name, out nint fn, out bool loadFailed)
    {
        lock (s_mu)
        {
            fn = 0;
            loadFailed = false;
            if (s_procs.TryGetValue(name, out (nint Addr, int Err) p) && p.Err == 0)
            {
                fn = p.Addr;
                return 0;
            }
            if (LoadLocked() is int le and not 0)
            {
                loadFailed = true;
                return le;
            }
            nint a = GetProcAddress(s_dll, name);
            int err = a == 0 ? Marshal.GetLastPInvokeError() : 0;
            s_procs[name] = (a, err);
            fn = a;
            return err;
        }
    }

    /// <summary>WHvGetCapability into buf.</summary>
    public static int GetCapability(nint fn, uint code, Span<byte> buf)
    {
        uint written;
        fixed (byte* p = buf)
        {
            return ((delegate* unmanaged<uint, void*, uint, uint*, int>)fn)(code, p, (uint)buf.Length, &written);
        }
    }

    /// <summary>WHvCreatePartition.</summary>
    public static int CreatePartition(nint fn, out nint partition)
    {
        nint h = 0;
        int hr = ((delegate* unmanaged<nint*, int>)fn)(&h);
        partition = h;
        return hr;
    }

    /// <summary>WHvSetupPartition and WHvDeletePartition.</summary>
    public static int PartitionCall(nint fn, nint partition) => ((delegate* unmanaged<nint, int>)fn)(partition);

    /// <summary>WHvSetPartitionProperty from buf.</summary>
    public static int SetPartitionProperty(nint fn, nint partition, uint code, ReadOnlySpan<byte> buf)
    {
        fixed (byte* p = buf)
        {
            return ((delegate* unmanaged<nint, uint, void*, uint, int>)fn)(partition, code, p, (uint)buf.Length);
        }
    }

    /// <summary>WHvGetPartitionProperty into buf.</summary>
    public static int GetPartitionProperty(nint fn, nint partition, uint code, Span<byte> buf)
    {
        uint written;
        fixed (byte* p = buf)
        {
            return ((delegate* unmanaged<nint, uint, void*, uint, uint*, int>)fn)(partition, code, p, (uint)buf.Length, &written);
        }
    }

    /// <summary>WHvMapGpaRange.</summary>
    public static int MapGpaRange(nint fn, nint partition, nint host, ulong gpa, ulong size, uint flags) =>
        ((delegate* unmanaged<nint, nint, ulong, ulong, uint, int>)fn)(partition, host, gpa, size, flags);

    /// <summary>WHvUnmapGpaRange.</summary>
    public static int UnmapGpaRange(nint fn, nint partition, ulong gpa, ulong size) =>
        ((delegate* unmanaged<nint, ulong, ulong, int>)fn)(partition, gpa, size);

    /// <summary>WHvCreateVirtualProcessor and WHvCancelRunVirtualProcessor: a partition, an index, and flags.</summary>
    public static int VPCall(nint fn, nint partition, uint index, uint flags) =>
        ((delegate* unmanaged<nint, uint, uint, int>)fn)(partition, index, flags);

    /// <summary>WHvDeleteVirtualProcessor.</summary>
    public static int DeleteVirtualProcessor(nint fn, nint partition, uint index) =>
        ((delegate* unmanaged<nint, uint, int>)fn)(partition, index);

    /// <summary>WHvRunVirtualProcessor over an exit-context buffer.</summary>
    public static int RunVirtualProcessor(nint fn, nint partition, uint index, Span<byte> exit, uint size)
    {
        fixed (byte* p = exit)
        {
            return ((delegate* unmanaged<nint, uint, void*, uint, int>)fn)(partition, index, p, size);
        }
    }

    /// <summary>WHvGetVirtualProcessorRegisters and WHvSetVirtualProcessorRegisters over names and 16-byte values.</summary>
    public static int Registers(nint fn, nint partition, uint index, ReadOnlySpan<uint> names, Span<byte> values)
    {
        fixed (uint* n = names)
        fixed (byte* v = values)
        {
            return ((delegate* unmanaged<nint, uint, uint*, uint, void*, int>)fn)(partition, index, n, (uint)names.Length, v);
        }
    }

    /// <summary>WHvGetVirtualProcessorState.</summary>
    public static int GetState(nint fn, nint partition, uint index, uint type, Span<byte> buf, out uint written)
    {
        uint w = 0;
        int hr;
        fixed (byte* p = buf)
        {
            hr = ((delegate* unmanaged<nint, uint, uint, void*, uint, uint*, int>)fn)(partition, index, type, buf.IsEmpty ? null : p, (uint)buf.Length, &w);
        }
        written = w;
        return hr;
    }

    /// <summary>WHvSetVirtualProcessorState.</summary>
    public static int SetState(nint fn, nint partition, uint index, uint type, ReadOnlySpan<byte> buf)
    {
        fixed (byte* p = buf)
        {
            return ((delegate* unmanaged<nint, uint, uint, void*, uint, int>)fn)(partition, index, type, p, (uint)buf.Length);
        }
    }

    /// <summary>WHvGetVirtualProcessorXsaveState, the call of builds without the state calls.</summary>
    public static int GetXsaveState(nint fn, nint partition, uint index, Span<byte> buf, out uint written)
    {
        uint w = 0;
        int hr;
        fixed (byte* p = buf)
        {
            hr = ((delegate* unmanaged<nint, uint, void*, uint, uint*, int>)fn)(partition, index, buf.IsEmpty ? null : p, (uint)buf.Length, &w);
        }
        written = w;
        return hr;
    }

    /// <summary>WHvSetVirtualProcessorXsaveState.</summary>
    public static int SetXsaveState(nint fn, nint partition, uint index, ReadOnlySpan<byte> buf)
    {
        fixed (byte* p = buf)
        {
            return ((delegate* unmanaged<nint, uint, void*, uint, int>)fn)(partition, index, p, (uint)buf.Length);
        }
    }

    /// <summary>FlushProcessWriteBuffers.</summary>
    public static void FlushProcessWriteBuffers() => FlushProcessWriteBuffersNative();

    /// <summary>VirtualAlloc of committed read-write memory. Returns 0 or the Win32 error.</summary>
    public static int VirtualAlloc(nuint size, out nint addr)
    {
        const uint memCommitReserve = 0x1000 | 0x2000, pageReadWrite = 0x04;
        nint r = VirtualAllocNative(0, size, memCommitReserve, pageReadWrite);
        addr = r;
        return r == 0 ? Marshal.GetLastPInvokeError() : 0;
    }

    /// <summary>VirtualFree with MEM_RELEASE. Returns 0 or the Win32 error.</summary>
    public static int VirtualFree(nint addr)
    {
        const uint memRelease = 0x8000;
        return VirtualFreeNative(addr, 0, memRelease) != 0 ? 0 : Marshal.GetLastPInvokeError();
    }

    // The serialized host counter: LFENCE; RDTSC on amd64, ISB; MRS X0,
    // CNTVCT_EL0 on arm64 (Go: readHostCounter in counter_amd64.s and
    // counter_arm64.s). .NET has no intrinsic for either, so a few bytes of
    // machine code run from an executable page.
    private static readonly nint s_counter = MakeCounterThunk();

    private static nint MakeCounterThunk()
    {
        if (!OperatingSystem.IsWindows())
        {
            return 0;
        }
        byte[] code = RuntimeInformation.ProcessArchitecture switch
        {
            // LFENCE; RDTSC; SHL RDX, 32; OR RAX, RDX; RET
            Architecture.X64 => [0x0F, 0xAE, 0xE8, 0x0F, 0x31, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x09, 0xD0, 0xC3],
            // ISB; MRS X0, CNTVCT_EL0; RET
            Architecture.Arm64 => [0xDF, 0x3F, 0x03, 0xD5, 0x40, 0xE0, 0x3B, 0xD5, 0xC0, 0x03, 0x5F, 0xD6],
            _ => [],
        };
        if (code.Length == 0)
        {
            return 0;
        }
        const uint memCommitReserve = 0x1000 | 0x2000, pageReadWrite = 0x04, pageExecuteRead = 0x20;
        nint page = VirtualAllocNative(0, 4096, memCommitReserve, pageReadWrite);
        if (page == 0)
        {
            return 0;
        }
        code.CopyTo(new Span<byte>((void*)page, code.Length));
        if (Win32.VirtualProtect(page, 4096, pageExecuteRead) != 0)
        {
            return 0;
        }
        FlushInstructionCache(GetCurrentProcess(), page, (nuint)code.Length);
        return page;
    }

    /// <summary>Whether the host counter thunk exists.</summary>
    public static bool HasHostCounter => s_counter != 0;

    /// <summary>Reads the serialized host counter: the TSC on amd64, CNTVCT_EL0 on arm64.</summary>
    public static ulong ReadHostCounter() => ((delegate* unmanaged<ulong>)s_counter)();

    [LibraryImport(Kernel32)]
    private static partial nint GetCurrentProcess();

    [LibraryImport(Kernel32)]
    private static partial int FlushInstructionCache(nint process, nint addr, nuint size);

    [LibraryImport(Kernel32, StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial nint LoadLibraryExW(string name, nint file, uint flags);

    [LibraryImport(Kernel32, StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    private static partial nint GetProcAddress(nint module, string name);

    [LibraryImport(Kernel32, EntryPoint = "FlushProcessWriteBuffers")]
    private static partial void FlushProcessWriteBuffersNative();

    [LibraryImport(Kernel32, EntryPoint = "VirtualAlloc", SetLastError = true)]
    private static partial nint VirtualAllocNative(nint addr, nuint size, uint type, uint protect);

    [LibraryImport(Kernel32, EntryPoint = "VirtualFree", SetLastError = true)]
    private static partial int VirtualFreeNative(nint addr, nuint size, uint type);
}
