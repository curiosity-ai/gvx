// macOS Hypervisor.framework calls (Go: hv_darwin.go, hv_darwin_arm64.go,
// features_darwin_arm64.go, and the counter assembly of
// counter_darwin_arm64.s in pkg/sentry/platform/hvf). The framework loads at
// run time, as Go's dlopen trampoline does, so the binary starts on hosts
// without it.
//
// Every hv_* call returns the 32-bit hv_return_t. The counter reads run a
// few instructions of machine code from a MAP_JIT page, because .NET has no
// MRS intrinsic for CNTPCT_EL0, CNTVCT_EL0, and CNTFRQ_EL0.
//
// Why unsafe: the calls go through function pointers that dlsym returns,
// with pointers to locals, and the exit structure lives in framework memory.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Gvx.Interop;

/// <summary>Thin wrappers over Hypervisor.framework and the libSystem calls of the hvf backend.</summary>
[SupportedOSPlatform("macos")]
public static unsafe partial class HypervisorFramework
{
    /// <summary>The framework path that Go passes to dlopen.</summary>
    public const string FrameworkPath = "/System/Library/Frameworks/Hypervisor.framework/Hypervisor";

    private const string LibSystem = "/usr/lib/libSystem.B.dylib";

    /// <summary>Opens the framework (RTLD_LAZY). Returns the handle, or 0 when dlopen fails.</summary>
    public static nint Open() => NativeLibrary.TryLoad(FrameworkPath, out nint h) ? h : 0;

    /// <summary>Resolves a symbol of an open framework, or returns 0.</summary>
    public static nint Symbol(nint handle, string name) =>
        NativeLibrary.TryGetExport(handle, name, out nint fn) ? fn : 0;

    /// <summary>Calls a framework function that takes no argument (hv_vm_destroy) or a null configuration (hv_vm_create).</summary>
    public static uint Call0(nint fn) => (uint)((delegate* unmanaged<nint, int>)fn)(0);

    /// <summary>hv_vm_map.</summary>
    public static uint VMMap(nint fn, nint host, ulong ipa, nuint size, ulong flags) =>
        (uint)((delegate* unmanaged<nint, ulong, nuint, ulong, int>)fn)(host, ipa, size, flags);

    /// <summary>hv_vm_unmap.</summary>
    public static uint VMUnmap(nint fn, ulong ipa, nuint size) =>
        (uint)((delegate* unmanaged<ulong, nuint, int>)fn)(ipa, size);

    /// <summary>A call that writes one uint32 through its only argument (hv_vm_get_max_vcpu_count, hv_vm_config_get_default_ipa_size).</summary>
    public static uint GetU32(nint fn, out uint value)
    {
        uint v = 0;
        int r = ((delegate* unmanaged<uint*, int>)fn)(&v);
        value = v;
        return (uint)r;
    }

    /// <summary>hv_vcpu_create with the default configuration. exit receives the address of the framework's hv_vcpu_exit_t.</summary>
    public static uint VCPUCreate(nint fn, out ulong id, out nint exit)
    {
        ulong v = 0;
        nint e = 0;
        int r = ((delegate* unmanaged<ulong*, nint*, nint, int>)fn)(&v, &e, 0);
        id = v;
        exit = e;
        return (uint)r;
    }

    /// <summary>hv_vcpu_destroy and hv_vcpu_run.</summary>
    public static uint VCPUCall(nint fn, ulong id) => (uint)((delegate* unmanaged<ulong, int>)fn)(id);

    /// <summary>hv_vcpus_exit for one vCPU.</summary>
    public static uint VCPUsExit(nint fn, ulong id)
    {
        ulong v = id;
        return (uint)((delegate* unmanaged<ulong*, uint, int>)fn)(&v, 1);
    }

    /// <summary>hv_vcpu_get_reg and hv_vcpu_get_sys_reg.</summary>
    public static uint GetReg(nint fn, ulong id, uint reg, out ulong value)
    {
        ulong v = 0;
        int r = ((delegate* unmanaged<ulong, uint, ulong*, int>)fn)(id, reg, &v);
        value = v;
        return (uint)r;
    }

    /// <summary>hv_vcpu_set_reg and hv_vcpu_set_sys_reg.</summary>
    public static uint SetReg(nint fn, ulong id, uint reg, ulong value) =>
        (uint)((delegate* unmanaged<ulong, uint, ulong, int>)fn)(id, reg, value);

    /// <summary>hv_vcpu_get_simd_fp_reg: one 128-bit Q register.</summary>
    public static uint GetSimdFPReg(nint fn, ulong id, uint reg, out ulong lo, out ulong hi)
    {
        ulong* v = stackalloc ulong[2];
        v[0] = 0;
        v[1] = 0;
        int r = ((delegate* unmanaged<ulong, uint, ulong*, int>)fn)(id, reg, v);
        lo = v[0];
        hi = v[1];
        return (uint)r;
    }

    /// <summary>hv_vcpu_get_vtimer_offset.</summary>
    public static uint GetVTimerOffset(nint fn, ulong id, out ulong value)
    {
        ulong v = 0;
        int r = ((delegate* unmanaged<ulong, ulong*, int>)fn)(id, &v);
        value = v;
        return (uint)r;
    }

    /// <summary>hv_vcpu_set_vtimer_offset.</summary>
    public static uint SetVTimerOffset(nint fn, ulong id, ulong value) =>
        (uint)((delegate* unmanaged<ulong, ulong, int>)fn)(id, value);

    /// <summary>hv_vcpu_config_create(); returns the configuration object or 0.</summary>
    public static nint ConfigCreate(nint fn) => ((delegate* unmanaged<nint>)fn)();

    /// <summary>hv_vcpu_config_get_feature_reg.</summary>
    public static uint ConfigGetFeatureReg(nint fn, nint config, uint reg, out ulong value)
    {
        ulong v = 0;
        int r = ((delegate* unmanaged<nint, uint, ulong*, int>)fn)(config, reg, &v);
        value = v;
        return (uint)r;
    }

    /// <summary>os_release of a framework object.</summary>
    public static void OSRelease(nint fn, nint obj) => ((delegate* unmanaged<nint, void>)fn)(obj);

    /// <summary>Reads the reason, syndrome, virtual address, and physical address of an hv_vcpu_exit_t.</summary>
    public static void ReadExit(nint exit, out uint reason, out ulong syndrome, out ulong va, out ulong pa)
    {
        reason = *(uint*)exit;
        syndrome = *(ulong*)(exit + 8);
        va = *(ulong*)(exit + 16);
        pa = *(ulong*)(exit + 24);
    }

    /// <summary>mach_absolute_time.</summary>
    public static ulong MachAbsoluteTime() => mach_absolute_time();

    [LibraryImport(LibSystem)]
    [SuppressGCTransition]
    private static partial ulong mach_absolute_time();

    // Counter thunks: each is ISB (where Go's assembly has one), MRS X0, reg,
    // and RET.
    private static readonly nint s_thunks = MakeThunks();

    private const int ThunkSystemCounter = 0, ThunkVirtualCounter = 16, ThunkFrequency = 32, ThunkYield = 48;

    private static nint MakeThunks()
    {
        if (!OperatingSystem.IsMacOS() || RuntimeInformation.ProcessArchitecture != Architecture.Arm64)
        {
            return 0;
        }
        const int protRWX = 7, mapPrivate = 0x2, mapAnon = 0x1000, mapJit = 0x800;
        long r = Posix.Mmap(0, 0x4000, protRWX, mapPrivate | mapAnon | mapJit, -1, 0);
        if (r < 0)
        {
            return 0;
        }
        nint page = (nint)r;
        uint[] code =
        [
            0xD5033FDF, 0xD53BE020, 0xD65F03C0, 0xD503201F, // ISB; MRS X0, CNTPCT_EL0; RET
            0xD5033FDF, 0xD53BE040, 0xD65F03C0, 0xD503201F, // ISB; MRS X0, CNTVCT_EL0; RET
            0xD53BE000, 0xD65F03C0, 0xD503201F, 0xD503201F, // MRS X0, CNTFRQ_EL0; RET
            0xD503203F, 0xD65F03C0, 0xD503201F, 0xD503201F, // YIELD; RET
        ];
        pthread_jit_write_protect_np(0);
        Span<byte> dst = new((void*)page, code.Length * 4);
        for (int i = 0; i < code.Length; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(dst[(i * 4)..], code[i]);
        }
        pthread_jit_write_protect_np(1);
        sys_icache_invalidate(page, (nuint)(code.Length * 4));
        return page;
    }

    /// <summary>Whether the counter thunks exist (macOS on arm64).</summary>
    public static bool HasCounters => s_thunks != 0;

    /// <summary>ISB; MRS CNTPCT_EL0 (Go: readSystemCounter).</summary>
    public static ulong ReadSystemCounter() => ((delegate* unmanaged<ulong>)(s_thunks + ThunkSystemCounter))();

    /// <summary>ISB; MRS CNTVCT_EL0 (Go: readHostVirtualCounter).</summary>
    public static ulong ReadVirtualCounter() => ((delegate* unmanaged<ulong>)(s_thunks + ThunkVirtualCounter))();

    /// <summary>MRS CNTFRQ_EL0 (Go: readCounterFreq).</summary>
    public static ulong ReadCounterFrequency() => ((delegate* unmanaged<ulong>)(s_thunks + ThunkFrequency))();

    /// <summary>YIELD (Go: cpuYield).</summary>
    public static void Yield() => ((delegate* unmanaged<void>)(s_thunks + ThunkYield))();

    [LibraryImport(LibSystem)]
    private static partial void pthread_jit_write_protect_np(int enabled);

    [LibraryImport(LibSystem)]
    private static partial void sys_icache_invalidate(nint start, nuint len);
}
