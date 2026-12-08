// Port of the framework calls of pkg/sentry/platform/hvf: hv_darwin.go,
// hv_darwin_arm64.go, features_darwin_arm64.go, and the counter assembly of
// counter_darwin_arm64.s. Calls go through Gvx.Interop.HypervisorFramework.

using System.Runtime.Versioning;
using Gvx.Interop;
using Gvx.Sentry.Platform.Hvcommon;
using HF = Gvx.Interop.HypervisorFramework;

namespace Gvx.Sentry.Platform.Hvf;

/// <summary>The resolved framework entry points (hvSymbols).</summary>
internal sealed class HvSymbols
{
    internal nint VmCreate, VmDestroy, VmMap, VmUnmap;
    internal nint VmGetMaxVCPUCount, VmConfigGetDefaultIPASize;
    internal nint VcpuCreate, VcpuDestroy, VcpuRun, VcpusExit;
    internal nint VcpuGetReg, VcpuSetReg, VcpuGetSysReg, VcpuSetSysReg, VcpuGetSimdFPReg;
    internal nint VcpuGetVTimerOffset, VcpuSetVTimerOffset;
    internal nint VcpuConfigCreate, VcpuConfigGetFeatureReg, OSRelease;
}

/// <summary>Framework calls (the hv* functions of hv_darwin.go and hv_darwin_arm64.go).</summary>
[SupportedOSPlatform("macos")]
internal static class HvCalls
{
    private static readonly Lazy<(HvSymbols? Syms, Exception? Err)> s_symbols = new(LoadSymbols);

    /// <summary>Opens the framework once and returns the resolved table (loadSymbols).</summary>
    internal static Exception? Symbols(out HvSymbols s)
    {
        (HvSymbols? syms, Exception? err) = s_symbols.Value;
        s = syms!;
        return err;
    }

    private static (HvSymbols?, Exception?) LoadSymbols()
    {
        nint handle = HF.Open();
        if (handle == 0)
        {
            return (null, new Exception("hvf: cannot open Hypervisor.framework"));
        }
        HvSymbols s = new();
        Exception? Resolve(string name, out nint dst)
        {
            dst = HF.Symbol(handle, name);
            return dst == 0 ? new Exception($"hvf: Hypervisor.framework does not export {name}") : null;
        }
        if ((Resolve("hv_vm_create", out s.VmCreate) ?? Resolve("hv_vm_destroy", out s.VmDestroy) ??
            Resolve("hv_vm_map", out s.VmMap) ?? Resolve("hv_vm_unmap", out s.VmUnmap) ??
            Resolve("hv_vm_get_max_vcpu_count", out s.VmGetMaxVCPUCount) ?? Resolve("hv_vcpu_create", out s.VcpuCreate) ??
            Resolve("hv_vcpu_destroy", out s.VcpuDestroy) ?? Resolve("hv_vcpu_run", out s.VcpuRun) ??
            Resolve("hv_vcpus_exit", out s.VcpusExit) ?? Resolve("hv_vcpu_get_reg", out s.VcpuGetReg) ??
            Resolve("hv_vcpu_set_reg", out s.VcpuSetReg) ?? Resolve("hv_vcpu_get_sys_reg", out s.VcpuGetSysReg) ??
            Resolve("hv_vcpu_set_sys_reg", out s.VcpuSetSysReg) ?? Resolve("hv_vcpu_get_simd_fp_reg", out s.VcpuGetSimdFPReg) ??
            Resolve("hv_vcpu_config_create", out s.VcpuConfigCreate) ??
            Resolve("hv_vcpu_config_get_feature_reg", out s.VcpuConfigGetFeatureReg) ??
            Resolve("os_release", out s.OSRelease)) is { } err)
        {
            return (null, err);
        }
        // Optional: stripped environments still load and fail closed in calibration.
        s.VmConfigGetDefaultIPASize = HF.Symbol(handle, "hv_vm_config_get_default_ipa_size");
        s.VcpuGetVTimerOffset = HF.Symbol(handle, "hv_vcpu_get_vtimer_offset");
        s.VcpuSetVTimerOffset = HF.Symbol(handle, "hv_vcpu_set_vtimer_offset");
        return (s, null);
    }

    /// <summary>Whether the framework and every entry point resolved (FrameworkSymbolsLoaded).</summary>
    internal static bool FrameworkSymbolsLoaded() => Symbols(out _) is null;

    internal static Exception? VMCreate() =>
        Symbols(out HvSymbols s) ?? Hvf.HvResult("hv_vm_create", HF.Call0(s.VmCreate));

    internal static Exception? VMDestroy() =>
        Symbols(out HvSymbols s) ?? Hvf.HvResult("hv_vm_destroy", HF.Call0(s.VmDestroy));

    internal static Exception? VMMap(nint host, ulong ipa, ulong size, ulong flags) =>
        Symbols(out HvSymbols s) ?? Hvf.HvResult("hv_vm_map", HF.VMMap(s.VmMap, host, ipa, (nuint)size, flags));

    internal static Exception? VMUnmap(ulong ipa, ulong size) =>
        Symbols(out HvSymbols s) ?? Hvf.HvResult("hv_vm_unmap", HF.VMUnmap(s.VmUnmap, ipa, (nuint)size));

    /// <summary>Creates a vCPU owned by the calling thread; exit stays valid until destroy (hvVCPUCreate).</summary>
    internal static Exception? VCPUCreate(out ulong id, out nint exit)
    {
        id = 0;
        exit = 0;
        if (Symbols(out HvSymbols s) is { } err)
        {
            return err;
        }
        return Hvf.HvResult("hv_vcpu_create", HF.VCPUCreate(s.VcpuCreate, out id, out exit));
    }

    internal static Exception? VCPUDestroy(ulong id) =>
        Symbols(out HvSymbols s) ?? Hvf.HvResult("hv_vcpu_destroy", HF.VCPUCall(s.VcpuDestroy, id));

    internal static Exception? VCPURun(ulong id) =>
        Symbols(out HvSymbols s) ?? Hvf.HvResult("hv_vcpu_run", HF.VCPUCall(s.VcpuRun, id));

    internal static Exception? VCPUsExit(ulong id) =>
        Symbols(out HvSymbols s) ?? Hvf.HvResult("hv_vcpus_exit", HF.VCPUsExit(s.VcpusExit, id));

    internal static Exception? GetReg(ulong id, uint reg, out ulong val)
    {
        val = 0;
        if (Symbols(out HvSymbols s) is { } err)
        {
            return err;
        }
        return Hvf.HvResult("hv_vcpu_get_reg", HF.GetReg(s.VcpuGetReg, id, reg, out val));
    }

    internal static Exception? SetReg(ulong id, uint reg, ulong val) =>
        Symbols(out HvSymbols s) ?? Hvf.HvResult("hv_vcpu_set_reg", HF.SetReg(s.VcpuSetReg, id, reg, val));

    internal static Exception? GetSysReg(ulong id, uint reg, out ulong val)
    {
        val = 0;
        if (Symbols(out HvSymbols s) is { } err)
        {
            return err;
        }
        return Hvf.HvResult("hv_vcpu_get_sys_reg", HF.GetReg(s.VcpuGetSysReg, id, reg, out val));
    }

    internal static Exception? SetSysReg(ulong id, uint reg, ulong val) =>
        Symbols(out HvSymbols s) ?? Hvf.HvResult("hv_vcpu_set_sys_reg", HF.SetReg(s.VcpuSetSysReg, id, reg, val));

    /// <summary>Reads one 128-bit Q register (hvGetSimdFPReg).</summary>
    internal static Exception? GetSimdFPReg(ulong id, uint q, out ulong lo, out ulong hi)
    {
        lo = hi = 0;
        if (Symbols(out HvSymbols s) is { } err)
        {
            return err;
        }
        return Hvf.HvResult("hv_vcpu_get_simd_fp_reg", HF.GetSimdFPReg(s.VcpuGetSimdFPReg, id, Hvf.HvSimdFPRegQ0 + q, out lo, out hi));
    }

    /// <summary>Reads the VTimer offset: guest CNTVCT_EL0 = mach_absolute_time - offset (hvGetVTimerOffset).</summary>
    internal static Exception? GetVTimerOffset(ulong id, out ulong val)
    {
        val = 0;
        if (Symbols(out HvSymbols s) is { } err)
        {
            return err;
        }
        if (s.VcpuGetVTimerOffset == 0)
        {
            return new HvError("hv_vcpu_get_vtimer_offset", Hvf.HvErrUnsupport);
        }
        return Hvf.HvResult("hv_vcpu_get_vtimer_offset", HF.GetVTimerOffset(s.VcpuGetVTimerOffset, id, out val));
    }

    internal static Exception? SetVTimerOffset(ulong id, ulong offset)
    {
        if (Symbols(out HvSymbols s) is { } err)
        {
            return err;
        }
        if (s.VcpuSetVTimerOffset == 0)
        {
            return new HvError("hv_vcpu_set_vtimer_offset", Hvf.HvErrUnsupport);
        }
        return Hvf.HvResult("hv_vcpu_set_vtimer_offset", HF.SetVTimerOffset(s.VcpuSetVTimerOffset, id, offset));
    }

    internal static Exception? VMMaxVCPUs(out int n)
    {
        n = 0;
        if (Symbols(out HvSymbols s) is { } err)
        {
            return err;
        }
        Exception? r = Hvf.HvResult("hv_vm_get_max_vcpu_count", HF.GetU32(s.VmGetMaxVCPUCount, out uint v));
        n = (int)v;
        return r;
    }

    /// <summary>The guest physical address width of a default VM (hvDefaultIPABits).</summary>
    internal static Exception? DefaultIPABits(out uint bits)
    {
        bits = 0;
        if (Symbols(out HvSymbols s) is { } err)
        {
            return err;
        }
        if (s.VmConfigGetDefaultIPASize == 0)
        {
            bits = Hvf.DefaultIPABits;
            return null;
        }
        return Hvf.HvResult("hv_vm_config_get_default_ipa_size", HF.GetU32(s.VmConfigGetDefaultIPASize, out bits));
    }

    /// <summary>The ID registers of a vCPU with the default configuration (hvDefaultFeatureRegisters).</summary>
    internal static Exception? DefaultFeatureRegisters(out IDRegisters ids)
    {
        ids = default;
        if (Symbols(out HvSymbols s) is { } err)
        {
            return err;
        }
        nint config = HF.ConfigCreate(s.VcpuConfigCreate);
        if (config == 0)
        {
            return new Exception("hvf: hv_vcpu_config_create returned no configuration");
        }
        try
        {
            foreach ((uint reg, int field) in (ReadOnlySpan<(uint, int)>)
                [(Hvf.HvFeatureRegIDAA64PFR0, 0), (Hvf.HvFeatureRegIDAA64ISAR0, 1), (Hvf.HvFeatureRegIDAA64ISAR1, 2), (Hvf.HvFeatureRegIDAA64MMFR2, 3)])
            {
                if (Hvf.HvResult("hv_vcpu_config_get_feature_reg", HF.ConfigGetFeatureReg(s.VcpuConfigGetFeatureReg, config, reg, out ulong v)) is { } ferr)
                {
                    ids = default;
                    return ferr;
                }
                switch (field)
                {
                    case 0:
                        ids.PFR0 = v;
                        break;
                    case 1:
                        ids.ISAR0 = v;
                        break;
                    case 2:
                        ids.ISAR1 = v;
                        break;
                    default:
                        ids.MMFR2 = v;
                        break;
                }
            }
            return null;
        }
        finally
        {
            HF.OSRelease(s.OSRelease, config);
        }
    }
}

/// <summary>The host counters of the engine (readMachAbsoluteTime, readSystemCounter, readHostVirtualCounter, readCounterFreq, cpuYield).</summary>
internal static class HvCounters
{
    /// <summary>mach_absolute_time; it pauses during host sleep and shares CNTFRQ_EL0 with the guest counter.</summary>
    internal static ulong MachAbsoluteTime() =>
        OperatingSystem.IsMacOS() ? HF.MachAbsoluteTime() : (ulong)System.Diagnostics.Stopwatch.GetTimestamp();

    /// <summary>CNTPCT_EL0, the hardware system counter.</summary>
    internal static ulong SystemCounter() =>
        OperatingSystem.IsMacOS() && HF.HasCounters ? HF.ReadSystemCounter() : (ulong)System.Diagnostics.Stopwatch.GetTimestamp();

    /// <summary>The host EL0 CNTVCT_EL0.</summary>
    internal static ulong HostVirtualCounter() =>
        OperatingSystem.IsMacOS() && HF.HasCounters ? HF.ReadVirtualCounter() : (ulong)System.Diagnostics.Stopwatch.GetTimestamp();

    /// <summary>CNTFRQ_EL0 in Hz.</summary>
    internal static ulong CounterFreq() =>
        OperatingSystem.IsMacOS() && HF.HasCounters ? HF.ReadCounterFrequency() : (ulong)System.Diagnostics.Stopwatch.Frequency;

    /// <summary>An ARM64 YIELD hint in spin loops.</summary>
    internal static void Yield()
    {
        if (OperatingSystem.IsMacOS() && HF.HasCounters)
        {
            HF.Yield();
        }
        else
        {
            Thread.SpinWait(1);
        }
    }
}
